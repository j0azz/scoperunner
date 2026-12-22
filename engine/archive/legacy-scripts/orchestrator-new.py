#!/usr/bin/env python3
"""
SCOPERUNNER - terminal orchestrator for the BountyFlow pipeline.

Stages:
  discovery  -> discover/update the bug-bounty scope
  recon      -> run passive or active reconnaissance
  lhfg       -> run the low-hanging-fruit stage
  vulnassess -> run the vulnerability assessment stage
  report     -> aggregate JSON/JSONL findings

Each stage is isolated in its own tmux session and can be viewed or attached
from the TUI.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Iterable

try:
    import curses
except ImportError:
    class _CursesFallback:
        A_BOLD = A_REVERSE = 0
        COLOR_WHITE = COLOR_GREEN = COLOR_CYAN = COLOR_RED = 0
        COLOR_YELLOW = COLOR_MAGENTA = COLOR_BLUE = 0
        KEY_BTAB = KEY_ENTER = KEY_BACKSPACE = 0

        @staticmethod
        def color_pair(pair):
            return pair

        @staticmethod
        def wrapper(_func):
            raise RuntimeError("The curses module is unavailable")

    curses = _CursesFallback()


ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "output"
STATUS_DIR = OUTPUT_DIR / ".status"
LOG_DIR = ROOT / "logs"
FLAGS_FILE = OUTPUT_DIR / "lhfg" / "FLAGS.json"
TMUX_BASE = "scope"
POLL_INTERVAL = 0.8
APPROVALS_FILE = STATUS_DIR / "approvals.json"
INSIGHTS_FILE = STATUS_DIR / "insights.json"
AGENT_STATE_FILE = STATUS_DIR / "agent_state.json"

STAGES = [
    {"name": "discovery", "script": "discovery.py", "desc": "Retrieve and update bug-bounty scope", "deps": []},
    {"name": "recon", "script": "recon.py", "desc": "Passive/active recon", "deps": []},
    {"name": "lhfg", "script": "lhfg.py", "desc": "Low-hanging-fruit checks", "deps": ["recon"]},
    {"name": "vulnassess", "script": "vulnassess.py", "desc": "Deep vulnerability assessment", "deps": ["lhfg"]},
    {"name": "codesec", "script": "codesec.py", "desc": "Source and repository security analysis", "deps": ["discovery", "recon"]},
    {"name": "report", "script": "report.py", "desc": "Aggregate information and confirmed vulnerability reports", "deps": ["vulnassess", "codesec"]},
]


stage_state: dict[str, dict] = {}
scope_file = ""
recon_mode = "passive"
current_tab = 0
input_buf = ""
msg = ""
msg_color = 0
detail_subtask: str | None = None

SUBTASKS = {
    "discovery": [
        "hackerone", "bugcrowd",
    ],
    "recon": [
        "subfinder", "amass_passive", "crtsh", "certspotter",
        "theharvester", "whois", "urlscan", "dns_records",
        "dig_reverse", "dnsrecon", "amass_active", "nmap",
        "whatweb", "wafw00f", "testssl",
    ],
    "lhfg": ["lhfg"],
    "vulnassess": [
        "normalize", "httpx", "dnsx", "nmap", "nuclei",
        "katana", "ffuf", "nikto",
    ],
    "report": ["aggregate"],
    "codesec": ["repositories", "python", "javascript", "typescript", "java",
                "go", "rust", "php", "ruby", "c", "cpp", "csharp",
                "kotlin", "swift", "snippets"],
}


def _run(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, stdout=kwargs.pop("capture_output", True) and subprocess.PIPE,
                          stderr=kwargs.pop("stderr", subprocess.PIPE), text=True, **kwargs)


def _cleanup() -> None:
    for name in stage_state:
        session = stage_state[name].get("tmux_session")
        if session:
            subprocess.run(["tmux", "kill-session", "-t", session],
                           capture_output=True)


atexit.register(_cleanup)


def init_state() -> None:
    global stage_state
    stage_state = {
        stage["name"]: {
            "status": "pending",
            "pid": None,
            "tmux_session": None,
            "exit_code": None,
            "current_task": "-",
            "started_at": None,
            "finished_at": None,
        }
        for stage in STAGES
    }


def read_status(stage: str) -> str:
    path = STATUS_DIR / f"{stage}.status"
    if path.exists():
        return path.read_text(encoding="utf-8", errors="replace").strip() or "-"
    return "-"


def write_status(stage: str, task: str) -> None:
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / f"{stage}.status").write_text(task, encoding="utf-8")


def subtask_file(stage: str) -> Path:
    return STATUS_DIR / f"{stage}.subtasks.json"


def load_subtasks(stage: str) -> dict[str, dict]:
    value = load_json(subtask_file(stage), {})
    return value if isinstance(value, dict) else {}


def save_subtask(stage: str, subtask: str, status: str,
                 current_task: str = "") -> None:
    entries = load_subtasks(stage)
    entries[subtask] = {
        "status": status,
        "task": current_task,
        "updated_at": datetime.now().isoformat(),
    }
    save_json(subtask_file(stage), entries)


def tmux_session_exists(session: str) -> bool:
    return _run(["tmux", "has-session", "-t", session]).returncode == 0


def tmux_pane_state(session: str) -> tuple[bool, int | None]:
    r = _run(["tmux", "list-panes", "-t", session, "-F", "#{pane_dead}|#{pane_pid}"])
    if r.returncode != 0:
        return False, None
    line = r.stdout.strip()
    if not line:
        return False, None
    dead_text, pid_text = (line.split("|", 1) + [""])[:2]
    try:
        pid = int(pid_text)
    except ValueError:
        pid = None
    return dead_text == "1", pid


def capture_pane(session: str) -> list[str]:
    if not tmux_session_exists(session):
        return ["[session not found]"]
    r = _run(["tmux", "capture-pane", "-t", session, "-p", "-S", "-100"])
    if r.returncode != 0:
        return ["[capture failed]"]
    lines = r.stdout.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    return lines[-100:] if lines else ["(empty)"]


def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value
    except (json.JSONDecodeError, OSError):
        return default


def save_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def load_approvals() -> list:
    value = load_json(APPROVALS_FILE, [])
    return value if isinstance(value, list) else []


def save_approvals(entries: Iterable[dict]) -> None:
    save_json(APPROVALS_FILE, list(entries))


def pending_approvals() -> list:
    return [entry for entry in load_approvals()
            if entry.get("status") == "pending"]


def load_insights() -> list:
    value = load_json(INSIGHTS_FILE, [])
    return value if isinstance(value, list) else []


def save_insights(entries: Iterable[dict]) -> None:
    save_json(INSIGHTS_FILE, list(entries)[-200:])


def load_agent_state() -> dict:
    value = load_json(AGENT_STATE_FILE,
                      {"decision_log": [], "total_approvals": 0,
                       "total_rejections": 0})
    return value if isinstance(value, dict) else {
        "decision_log": [], "total_approvals": 0, "total_rejections": 0}


def save_agent_state(state: dict) -> None:
    save_json(AGENT_STATE_FILE, state)


def log_decision(action: str, task_id: str, tool: str, target: str,
                 detail: str = "") -> None:
    state = load_agent_state()
    log = state.setdefault("decision_log", [])
    log.append({
        "time": datetime.now().isoformat(),
        "action": action,
        "task_id": task_id,
        "tool": tool,
        "target": target,
        "detail": detail,
    })
    state["decision_log"] = log[-500:]
    if action == "approved":
        state["total_approvals"] = state.get("total_approvals", 0) + 1
    elif action == "rejected":
        state["total_rejections"] = state.get("total_rejections", 0) + 1
    save_agent_state(state)


def approve_approval(task_id: str, by: str = "user") -> bool:
    entries = load_approvals()
    for entry in entries:
        if entry.get("id") == task_id and entry.get("status") == "pending":
            entry.update({
                "status": "approved", "decision": "approved",
                "decided_at": datetime.now().isoformat(), "approved_by": by,
            })
            save_approvals(entries)
            return True
    return False


def reject_approval(task_id: str, by: str = "user") -> bool:
    entries = load_approvals()
    for entry in entries:
        if entry.get("id") == task_id and entry.get("status") == "pending":
            entry.update({
                "status": "rejected", "decision": "rejected",
                "decided_at": datetime.now().isoformat(), "rejected_by": by,
            })
            save_approvals(entries)
            return True
    return False


def signal_approval(task_id: str, decision: str) -> None:
    directory = STATUS_DIR / "approvals"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{task_id}.decision").write_text(decision, encoding="utf-8")


def has_findings() -> bool:
    if not FLAGS_FILE.exists():
        return False
    value = load_json(FLAGS_FILE, None)
    if isinstance(value, list):
        return bool(value)
    if isinstance(value, dict):
        return bool(value)
    return False


def _stage_command(name: str, scope: str, log_file: Path) -> str:
    python = shlex.quote(sys.executable)
    scope_q = shlex.quote(str(scope))
    log_q = shlex.quote(str(log_file))

    if name == "recon":
        payload = (
            f"{python} {shlex.quote(str(ROOT / 'recon.py'))} "
            f"{scope_q} --once"
        )
    elif name == "discovery":
        payload = f"BOUNTYFLOW_ONCE=1 {python} {shlex.quote(str(ROOT / 'discovery.py'))}"
    elif name == "lhfg":
        payload = f"{python} {shlex.quote(str(ROOT / 'lhfg.py'))} {scope_q}"
    elif name == "vulnassess":
        payload = f"{python} {shlex.quote(str(ROOT / 'vulnassess.py'))} {scope_q}"
    elif name == "codesec":
        payload = f"{python} {shlex.quote(str(ROOT / 'codesec.py'))} {scope_q}"
    elif name == "report":
        payload = f"{python} {shlex.quote(str(ROOT / 'report.py'))} {scope_q}"
    else:
        code = (
            "from pathlib import Path; import json, datetime;"
            "root=Path('reports'); root.mkdir(parents=True,exist_ok=True);"
            "files=list(Path('.').glob('**/FLAGS.json'))+list(root.glob('**/*.jsonl'));"
            "items=[];"
            "[items.extend(json.loads(p.read_text()) if isinstance(json.loads(p.read_text()),list) else [json.loads(p.read_text())]) for p in files if p.exists()];"
            "out=root/f\"summary_{datetime.datetime.now():%Y%m%d_%H%M%S}.json\";"
            "out.write_text(json.dumps({'count':len(items),'findings':items},indent=2))"
        )
        payload = f"{python} -c {shlex.quote(code)}"
    return f"{payload} 2>&1 | tee {log_q}"


def spawn_stage(name: str) -> bool:
    state = stage_state[name]
    if state["status"] == "running":
        return False

    info = next(stage for stage in STAGES if stage["name"] == name)
    if any(stage_state[dep]["status"] not in ("running", "done")
           for dep in info["deps"]):
        return False

    script = info["script"]
    if name != "report" and (not script or not (ROOT / script).exists()):
        state.update({"status": "failed", "current_task": f"missing {script}",
                      "finished_at": datetime.now()})
        write_status(name, f"failed: missing {script}")
        return False

    if name == "lhfg" and script and (ROOT / script).stat().st_size == 0:
        state.update({"status": "failed",
                      "current_task": "lhfg.py is empty",
                      "finished_at": datetime.now()})
        write_status(name, "failed: lhfg.py is empty")
        return False

    session = f"{TMUX_BASE}_{name}"
    if tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session],
                       capture_output=True)
        time.sleep(0.2)

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOG_DIR / f"{name}_{datetime.now():%Y%m%d_%H%M%S}.log"
    exit_file = STATUS_DIR / f"{name}.exit"
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    exit_file.unlink(missing_ok=True)

    command = _stage_command(name, scope_file, log_file)
    wrapper = f"{command}; rc=$?; printf '%s' \"$rc\" > {shlex.quote(str(exit_file))}"

    try:
        result = _run(["tmux", "new-session", "-d", "-s", session,
                       "-x", "200", "-y", "50", "bash", "-lc", wrapper])
        if result.returncode != 0:
            return False
        _run(["tmux", "set-option", "-t", session, "remain-on-exit", "on"])
        if name == "recon":
            time.sleep(0.5)
            _run(["tmux", "send-keys", "-t", session, "-l",
                  f"recon_mode = {recon_mode}"])
            _run(["tmux", "send-keys", "-t", session, "Enter"])
            time.sleep(0.2)
            _run(["tmux", "send-keys", "-t", session, "-l", "run"])
            _run(["tmux", "send-keys", "-t", session, "Enter"])
    except (OSError, subprocess.SubprocessError):
        return False

    time.sleep(0.15)
    _run(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"])
    _, pane_pid = tmux_pane_state(session)
    state.update({
        "status": "running",
        "tmux_session": session,
        "pid": pane_pid,
        "exit_code": None,
        "started_at": datetime.now(),
        "finished_at": None,
        "current_task": f"starting {script or 'report'}",
    })
    write_status(name, f"starting {script or 'report'}")
    return True


def kill_stage(name: str) -> bool:
    state = stage_state[name]
    if state["status"] not in ("running", "queued"):
        return False

    session = state["tmux_session"]
    if session and tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session],
                       capture_output=True)

    pid = state.get("pid")
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    state.update({
        "status": "killed",
        "finished_at": datetime.now(),
        "current_task": "killed",
    })
    write_status(name, "killed")
    return True


def update_statuses() -> None:
    global msg, msg_color

    for name, state in stage_state.items():
        status_file_task = read_status(name)
        if status_file_task and status_file_task not in ("-", "starting"):
            if state["status"] == "running":
                state["current_task"] = status_file_task

        if state["status"] != "running":
            continue
        session = state["tmux_session"]
        dead, _ = tmux_pane_state(session) if session else (False, None)
        exit_file = STATUS_DIR / f"{name}.exit"
        exit_code = None
        if exit_file.exists():
            try:
                exit_code = int(exit_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                pass

        if dead or not tmux_session_exists(session):
            state["exit_code"] = exit_code
            state["finished_at"] = datetime.now()
            if exit_code is None:
                state["status"] = "done"
                state["current_task"] = "finished"
            elif exit_code == 0:
                state["status"] = "done"
                state["current_task"] = "finished"
            else:
                state["status"] = "failed"
                state["current_task"] = f"exit {exit_code}"
            write_status(name, state["current_task"])

        else:
            task = read_status(name)
            if task and task != "-":
                state["current_task"] = task

    for stage in STAGES:
        name = stage["name"]
        state = stage_state[name]
        if state["status"] != "queued":
            continue
        if not all(stage_state[dep]["status"] == "done"
                   for dep in stage["deps"]):
            continue
        if spawn_stage(name):
            msg = f"[auto] {name} started"
            msg_color = curses.color_pair(2)


def add_insight(insight_type: str, message: str,
                source_tool: str = "", source_target: str = "") -> None:
    entries = load_insights()
    entries.append({
        "type": insight_type,
        "message": message,
        "source_tool": source_tool,
        "source_target": source_target,
        "timestamp": datetime.now().isoformat(),
    })
    save_insights(entries)


def clear_insights() -> None:
    save_insights([])


def clear_approvals() -> None:
    save_approvals([])


def handle_command(command: str) -> tuple[str, int] | None:
    global current_tab, recon_mode, detail_subtask
    parts = shlex.split(command)
    if not parts:
        return None
    action = parts[0].lower()

    if action in ("quit", "exit", "q"):
        raise KeyboardInterrupt

    if action == "start":
        names = parts[1:] or [stage["name"] for stage in STAGES]
        if len(names) >= 2 and names[0] in stage_state:
            stage_name = names[0]
            subtask = names[1]
            state = stage_state[stage_name]
            if state["status"] != "running":
                return f"{stage_name} is not running", curses.color_pair(4)
            session = state["tmux_session"]
            if not session or not tmux_session_exists(session):
                return f"No active session for {stage_name}", curses.color_pair(4)
            if subtask not in SUBTASKS.get(stage_name, []):
                return f"Unknown subtask: {stage_name}/{subtask}", curses.color_pair(4)
            if stage_name == "recon":
                subprocess.run(["tmux", "send-keys", "-t", session,
                                "-l", f"run {subtask}"])
                subprocess.run(["tmux", "send-keys", "-t", session, "Enter"])
            elif stage_name == "discovery":
                subprocess.run(["tmux", "send-keys", "-t", session,
                                "-l", "refresh"])
                subprocess.run(["tmux", "send-keys", "-t", session, "Enter"])
            else:
                return f"{stage_name}/{subtask} has no independent runner", curses.color_pair(5)
            save_subtask(stage_name, subtask, "running", f"starting {subtask}")
            write_status(stage_name, f"{subtask}: running")
            return f"{stage_name}/{subtask} started", curses.color_pair(2)
        for name in names:
            if name not in stage_state:
                return f"Unknown stage: {name}", curses.color_pair(4)
            state = stage_state[name]
            if state["status"] == "running":
                return f"{name} is already running", curses.color_pair(4)
            info = next(stage for stage in STAGES if stage["name"] == name)
            pending = [dep for dep in info["deps"]
                       if stage_state[dep]["status"] not in ("running", "done")]
            if pending:
                return f"{name} requires: {', '.join(pending)}", curses.color_pair(4)
            if spawn_stage(name):
                tab = next(i for i, stage in enumerate(STAGES)
                           if stage["name"] == name) + 1
                return f"{name} started - press {tab} to view", curses.color_pair(2)
            return f"{name} failed to start", curses.color_pair(4)
        return None

    if action in ("stop", "kill"):
        if len(parts) < 2:
            return "Usage: stop <stage>", curses.color_pair(5)
        name = parts[1]
        if len(parts) >= 3:
            subtask = parts[2]
            if subtask not in SUBTASKS.get(name, []):
                return f"Unknown subtask: {name}/{subtask}", curses.color_pair(4)
            state = stage_state.get(name, {})
            session = state.get("tmux_session")
            if state.get("status") != "running" or not session:
                return f"{name} is not running", curses.color_pair(4)
            subprocess.run(["tmux", "send-keys", "-t", session, "C-c"])
            save_subtask(name, subtask, "stopped", "stopped by user")
            write_status(name, f"{subtask}: stopped")
            return f"{name}/{subtask} stopped", curses.color_pair(4)
        if name not in stage_state:
            return f"Unknown stage: {name}", curses.color_pair(4)
        if kill_stage(name):
            return f"{name} stopped", curses.color_pair(4)
        return f"{name} is not running", curses.color_pair(4)

    if action == "send":
        if len(parts) < 3:
            return "Usage: send <stage> <command>", curses.color_pair(5)
        name = parts[1]
        if name not in stage_state:
            return f"Unknown stage: {name}", curses.color_pair(4)
        state = stage_state[name]
        session = state.get("tmux_session")
        if state["status"] != "running" or not session or not tmux_session_exists(session):
            return f"No active session for {name}", curses.color_pair(4)
        text = " ".join(parts[2:])
        subprocess.run(["tmux", "send-keys", "-t", session, "-l", text])
        subprocess.run(["tmux", "send-keys", "-t", session, "Enter"])
        write_status(name, f"command: {text}")
        return f"Sent to {name}: {text}", curses.color_pair(3)

    if action == "detail":
        if len(parts) < 2:
            return "Usage: detail <stage> [subtask]", curses.color_pair(5)
        name = parts[1]
        if name not in stage_state:
            return f"Unknown stage: {name}", curses.color_pair(4)
        if len(parts) >= 3:
            subtask = parts[2]
            if subtask not in SUBTASKS.get(name, []):
                return f"Unknown subtask: {name}/{subtask}", curses.color_pair(4)
            detail_subtask = subtask
            subtask_state = load_subtasks(name).get(subtask, {})
            current_tab = next(i for i, stage in enumerate(STAGES)
                               if stage["name"] == name) + 1
            status = subtask_state.get("status", "pending")
            task = subtask_state.get("task", "not started")
            return f"{name}/{subtask}: {status} - {task}", curses.color_pair(3)
        detail_subtask = None
        state = stage_state[name]
        current_tab = next(i for i, stage in enumerate(STAGES)
                           if stage["name"] == name) + 1
        return (f"{name}: {state['status']} - {state['current_task']} "
                f"(pid={state['pid'] or '-'}, deps="
                f"{', '.join(next(s for s in STAGES if s['name'] == name)['deps']) or 'none'})",
                curses.color_pair(3))

    if action in ("view", "show"):
        if len(parts) < 2:
            return "Usage: view <stage>", curses.color_pair(5)
        name = parts[1]
        if name not in stage_state:
            return f"Unknown stage: {name}", curses.color_pair(4)
        current_tab = next(i for i, stage in enumerate(STAGES)
                           if stage["name"] == name) + 1
        return f"Viewing {name}", curses.color_pair(3)

    if action == "attach":
        if len(parts) < 2:
            return "Usage: attach <stage>", curses.color_pair(5)
        name = parts[1]
        session = stage_state.get(name, {}).get("tmux_session")
        if not session or not tmux_session_exists(session):
            return f"No active session for {name}", curses.color_pair(4)
        curses.nocbreak()
        curses.echo()
        curses.curs_set(1)
        subprocess.run(["tmux", "attach", "-t", session])
        curses.nodelay(True)
        curses.noecho()
        curses.curs_set(0)
        return f"Detached from {name}", curses.color_pair(3)

    if action == "logs":
        if len(parts) < 2:
            return "Usage: logs <stage> [n]", curses.color_pair(5)
        name = parts[1]
        try:
            count = int(parts[2]) if len(parts) > 2 else 10
        except ValueError:
            count = 10
        files = sorted(LOG_DIR.glob(f"{name}_*.log"))
        if not files:
            return f"No logs for {name}", curses.color_pair(5)
        lines = files[-1].read_text(encoding="utf-8", errors="replace").splitlines()
        tail = lines[-count:]
        return f"{name}: {tail[-1][:80] if tail else '(empty)'}", curses.color_pair(7)

    if action == "flags":
        value = load_json(FLAGS_FILE, None)
        if not isinstance(value, list):
            return "No findings yet", curses.color_pair(5)
        critical = sum(1 for finding in value
                        if finding.get("severity") == "critical")
        high = sum(1 for finding in value
                   if finding.get("severity") == "high")
        return f"{len(value)} findings ({critical} critical, {high} high)", curses.color_pair(5)

    if action == "status":
        name = parts[1] if len(parts) >= 2 else None
        if name:
            if name not in stage_state:
                if "/" in name:
                    stage_name, subtask = name.split("/", 1)
                    subtask_state = load_subtasks(stage_name).get(subtask, {})
                    if subtask_state:
                        return (f"{stage_name}/{subtask}: "
                                f"{subtask_state.get('status', 'pending')} - "
                                f"{subtask_state.get('task', '')}",
                                curses.color_pair(3))
                return f"Unknown stage/subtask: {name}", curses.color_pair(4)
            state = stage_state[name]
            return f"{name}: {state['status']} - {state['current_task']}", curses.color_pair(3)
        lines = [f"{stage['name']}: {stage_state[stage['name']]['status']} "
                 f"- {stage_state[stage['name']]['current_task']}"
                 for stage in STAGES]
        return "\n".join(lines), curses.color_pair(7)

    if action in ("approve", "reject", "approve-all", "reject-all"):
        if action in ("approve", "reject") and len(parts) < 2:
            return f"Usage: {action} <id>", curses.color_pair(5)

        if action in ("approve", "reject"):
            task_id = parts[1]
            approved = action == "approve"
            changed = approve_approval(task_id) if approved else reject_approval(task_id)
            if not changed:
                return "Approval not found or already decided", curses.color_pair(4)
            entry = next((item for item in load_approvals()
                          if item.get("id") == task_id), {})
            decision = "approved" if approved else "rejected"
            log_decision(decision, task_id, entry.get("tool", "?"),
                         entry.get("target", "?"), f"{decision} via TUI")
            signal_approval(task_id, decision)
            icon = "[+]" if approved else "[x]"
            return f"{icon} {task_id} {decision}", (
                curses.color_pair(2) if approved else curses.color_pair(4))

        approved = action == "approve-all"
        pending = pending_approvals()
        if not pending:
            return "No pending approvals", curses.color_pair(7)
        for entry in pending:
            task_id = entry["id"]
            if approved:
                approve_approval(task_id)
                decision = "approved"
            else:
                reject_approval(task_id)
                decision = "rejected"
            log_decision(decision, task_id, entry.get("tool", "?"),
                         entry.get("target", "?"), action)
            signal_approval(task_id, decision)
        icon = "[+]" if approved else "[x]"
        return f"{icon} {len(pending)} approvals {decision}s", (
            curses.color_pair(2) if approved else curses.color_pair(4))

    if action == "insights":
        entries = load_insights()
        if not entries:
            return "No insights yet", curses.color_pair(7)
        icons = {"info": "[i]", "warning": "[!]", "critical": "[x]", "success": "[+]"}
        lines = [
            f"{icons.get(entry.get('type', ''), '*')} {entry.get('message', '')}"
            for entry in entries[-10:]
        ]
        return "\n".join(lines), curses.color_pair(7)

    if action == "clear":
        if len(parts) >= 2 and parts[1].lower() == "insights":
            clear_insights()
            return "Insights cleared", curses.color_pair(3)
        if len(parts) >= 2 and parts[1].lower() == "approvals":
            count = len(pending_approvals())
            for entry in pending_approvals():
                reject_approval(entry["id"])
            clear_approvals()
            return f"{count} pending approvals cleared", curses.color_pair(3)
        return "Usage: clear insights | clear approvals", curses.color_pair(5)

    if action == "mode":
        if len(parts) < 2:
            return "Usage: mode passive|chaos", curses.color_pair(5)
        mode = parts[1].lower()
        if mode not in ("passive", "chaos"):
            return "Usage: mode passive|chaos", curses.color_pair(4)
        recon_mode = mode
        return f"Recon mode set to {mode}", curses.color_pair(2)

    if action in ("help", "?"):
        return (
            "0-6 switch | start [stage...] | start <stage> <subtask> "
            "| stop <stage> [subtask] | detail <stage> [subtask] "
            "| send <stage> <command> | attach <stage> "
            "| view <stage> | status [stage] | logs <stage> [n] | flags "
            "| approve/reject <id> | approve-all/reject-all "
            "| mode passive|chaos | quit",
            curses.color_pair(7),
        )

    return f"Unknown command: {action}. Type 'help'", curses.color_pair(4)


def tab_labels() -> list[str]:
    labels = ["0:dashboard"]
    labels.extend(f"{index}:{stage['name'][:8]}"
                  for index, stage in enumerate(STAGES, 1))
    labels.append(f"{len(STAGES) + 1}:agent")
    return labels


def render_tab_bar(stdscr, row: int, width: int) -> None:
    column = 2
    for index, label in enumerate(tab_labels()):
        if column + len(label) >= width:
            break
        color = (curses.color_pair(6) | curses.A_REVERSE
                 if index == current_tab else curses.color_pair(7))
        stdscr.addstr(row, column, label, color)
        column += len(label) + 3


def safe_addstr(stdscr, row: int, column: int, text: str, color=0) -> None:
    height, width = stdscr.getmaxyx()
    if row < 0 or row >= height or column >= width:
        return
    available = width - column
    if available > 0:
        try:
            stdscr.addstr(row, column, text[:available], color)
        except curses.error:
            pass


def render_dashboard(stdscr, height: int, width: int) -> None:
    safe_addstr(stdscr, 0, max(0, (width - 32) // 2),
                "  S C O P E R U N N E R  ", curses.color_pair(6) | curses.A_BOLD)
    safe_addstr(stdscr, 1, 0, "=" * min(width - 1, 62), curses.color_pair(6))
    render_tab_bar(stdscr, 2, width)
    safe_addstr(stdscr, 4, 2, f"{'STAGE':<14}{'STATUS':<14}{'CURRENT TASK'}",
                curses.A_BOLD)
    safe_addstr(stdscr, 5, 2, "-" * min(width - 4, 62))

    colors = {
        "pending": curses.color_pair(5),
        "running": curses.color_pair(2) | curses.A_BOLD,
        "done": curses.color_pair(3),
        "failed": curses.color_pair(4),
        "killed": curses.color_pair(4),
        "queued": curses.color_pair(7),
    }
    icons = {"pending": "o", "running": "*", "done": "+", "failed": "x",
             "killed": "x", "queued": "~"}

    for index, stage in enumerate(STAGES):
        row = 6 + index
        if row >= height - 5:
            break
        name = stage["name"]
        state = stage_state[name]
        status = state["status"]
        safe_addstr(stdscr, row, 2, name.ljust(14))
        safe_addstr(stdscr, row, 16,
                    f"{icons.get(status, '?')} {status:<12}",
                    colors.get(status, curses.color_pair(1)))
        safe_addstr(stdscr, row, 30, state["current_task"])

    findings = load_json(FLAGS_FILE, None)
    row = 6 + len(STAGES)
    if row < height - 4:
        if isinstance(findings, list):
            critical = sum(1 for item in findings
                           if item.get("severity") == "critical")
            safe_addstr(stdscr, row, 2,
                        f"FLAGS: {len(findings)} ({critical} critical)",
                        curses.color_pair(5))
        else:
            safe_addstr(stdscr, row, 2, "FLAGS: none", curses.color_pair(7))
    if row + 1 < height - 3:
        pending = len(pending_approvals())
        state = load_agent_state()
        safe_addstr(stdscr, row + 1, 2,
                    f"AGENT: {state.get('total_approvals', 0)} approved, "
                    f"{state.get('total_rejections', 0)} rejected"
                    f"{' - ' + str(pending) + ' pending' if pending else ''}",
                    curses.color_pair(3))

    if msg:
        message_row = height - 3
        safe_addstr(stdscr, message_row, 2, msg, msg_color)
    prompt = "> " + input_buf
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def render_stage_view(stdscr, height: int, width: int, tab: int) -> None:
    global detail_subtask
    stage = STAGES[tab - 1]
    name = stage["name"]
    state = stage_state[name]
    render_tab_bar(stdscr, 0, width)
    color = {
        "running": curses.color_pair(2) | curses.A_BOLD,
        "done": curses.color_pair(3),
        "failed": curses.color_pair(4),
        "killed": curses.color_pair(4),
        "queued": curses.color_pair(5),
    }.get(state["status"], curses.color_pair(1))
    safe_addstr(stdscr, 1, 0,
                f"  {name} [{state['status']}] {state['current_task']}",
                color)
    safe_addstr(stdscr, 2, 0, "-" * min(width - 1, 80), curses.color_pair(6))
    session = state["tmux_session"]
    lines = capture_pane(session) if session and tmux_session_exists(session) else [
        f"[{name} is not running]"
    ]
    subtasks = load_subtasks(name)
    row = 3
    if detail_subtask:
        subtask_state = subtasks.get(detail_subtask, {})
        safe_addstr(stdscr, row, 2,
                    f"SUBTASK {detail_subtask}: "
                    f"{subtask_state.get('status', 'pending')} - "
                    f"{subtask_state.get('task', 'not started')}",
                    curses.color_pair(5))
        row += 2
    elif SUBTASKS.get(name):
        safe_addstr(stdscr, row, 2, "SUBTASKS:", curses.A_BOLD)
        row += 1
        for subtask in SUBTASKS[name][:max(1, height - row - 5)]:
            subtask_state = subtasks.get(subtask, {})
            status = subtask_state.get("status", "pending")
            task = subtask_state.get("task", "")
            safe_addstr(stdscr, row, 4,
                        f"{subtask:<18} {status:<9} {task}")
            row += 1
        row += 1

    terminal_rows = height - row - 2
    visible = lines[-max(1, terminal_rows):]
    for index, line in enumerate(visible):
        if row + index >= height - 2:
            break
        safe_addstr(stdscr, row + index, 2, line)
    safe_addstr(stdscr, height - 1, 0,
                "> " + input_buf,
                curses.A_BOLD)
    stdscr.move(height - 1, min(len("> " + input_buf), width - 1))


def render_agent_view(stdscr, height: int, width: int) -> None:
    render_tab_bar(stdscr, 0, width)
    safe_addstr(stdscr, 1, 2, "AUTONOMOUS AGENT", curses.color_pair(6) | curses.A_BOLD)
    safe_addstr(stdscr, 2, 2, "-" * min(width - 4, 62), curses.color_pair(6))

    row = 4
    pending = pending_approvals()
    safe_addstr(stdscr, row, 2, f"PENDING APPROVALS ({len(pending)})",
                curses.A_BOLD)
    row += 1
    if pending:
        for entry in pending[:8]:
            safe_addstr(stdscr, row, 4,
                        f"[{entry.get('id', '?')}] "
                        f"{entry.get('tool', '?')} -> {entry.get('target', '?')}")
            row += 1
            if row < height - 3:
                safe_addstr(stdscr, row, 6, entry.get("command", "")[:width - 8])
                row += 1
    else:
        safe_addstr(stdscr, row, 4, "(none)", curses.color_pair(7))
        row += 1

    row += 1
    insights = load_insights()
    safe_addstr(stdscr, row, 2, f"INSIGHTS ({len(insights)})", curses.A_BOLD)
    row += 1
    for entry in insights[-8:]:
        safe_addstr(stdscr, row, 4,
                    f"{entry.get('type', 'info')}: {entry.get('message', '')}")
        row += 1
        if row >= height - 2:
            break

    prompt = "> " + input_buf
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def run_tui(stdscr) -> None:
    global current_tab, input_buf, msg, msg_color
    curses.curs_set(0)
    curses.noecho()
    curses.cbreak()
    stdscr.nodelay(True)
    stdscr.keypad(True)
    curses.start_color()
    curses.use_default_colors()
    for pair, color in enumerate(
        (curses.COLOR_WHITE, curses.COLOR_GREEN, curses.COLOR_CYAN,
         curses.COLOR_RED, curses.COLOR_YELLOW, curses.COLOR_MAGENTA,
         curses.COLOR_BLUE),
        1,
    ):
        curses.init_pair(pair, color, -1)

    last_poll = 0.0
    max_tab = len(STAGES) + 1
    while True:
        now = time.time()
        if now - last_poll >= POLL_INTERVAL:
            update_statuses()
            last_poll = now

        key = stdscr.getch()
        if key != -1:
            if key == 9:
                current_tab = (current_tab + 1) % (max_tab + 1)
                msg = ""
            elif key == curses.KEY_BTAB:
                current_tab = (current_tab - 1) % (max_tab + 1)
                msg = ""
            elif not input_buf and key in [ord(str(index)) for index in range(max_tab + 1)]:
                current_tab = key - ord("0")
                msg = ""
            elif key == ord("q") and not input_buf:
                if current_tab != 0:
                    current_tab = 0
                    msg = ""
                else:
                    raise KeyboardInterrupt
            elif key in (curses.KEY_ENTER, 10, 13):
                command = input_buf.strip()
                input_buf = ""
                if command:
                    result = handle_command(command)
                    if result:
                        msg, msg_color = result
                    update_statuses()
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                input_buf = input_buf[:-1]
            elif 32 <= key < 127:
                input_buf += chr(key)

        stdscr.erase()
        height, width = stdscr.getmaxyx()
        if current_tab == 0:
            render_dashboard(stdscr, height, width)
        elif 1 <= current_tab <= len(STAGES):
            render_stage_view(stdscr, height, width, current_tab)
        elif current_tab == len(STAGES) + 1:
            render_agent_view(stdscr, height, width)
        stdscr.refresh()
        time.sleep(0.05)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SCOPERUNNER stage orchestrator")
    parser.add_argument("scope", nargs="?", default=str(ROOT / "scope" / "hackerone_assets.txt"),
                        help="CSV scope file")
    parser.add_argument("mode", nargs="?", choices=("passive", "chaos"),
                        default="passive", help="Recon mode")
    parser.add_argument("--mode", dest="mode_option",
                        choices=("passive", "chaos"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--start", nargs="*", metavar="STAGE",
                        help="Start stages immediately")
    parser.add_argument("--no-prompt", action="store_true",
                        help="Start requested stages without prompts")
    return parser.parse_args()


def main() -> int:
    global scope_file, recon_mode
    args = parse_args()
    scope_file = str(Path(args.scope).resolve())
    recon_mode = args.mode_option or args.mode

    for directory in (OUTPUT_DIR, STATUS_DIR, LOG_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    if not os.path.exists(scope_file):
        print(f"[!] Scope file not found: {scope_file}")
        return 1
    if shutil.which("tmux") is None:
        print("[!] tmux is required. Run this orchestrator inside WSL or Kali Linux.")
        return 1
    if not hasattr(curses, "initscr"):
        print("[!] curses is unavailable. Run this orchestrator inside a Linux terminal.")
        return 1

    leftover = _run([
        "bash", "-lc",
        f"tmux list-sessions -F '{{{{session_name}}}}' 2>/dev/null "
        f"| grep '^{TMUX_BASE}_' || true",
    ]).stdout.strip().splitlines()
    if leftover:
        print(f"[!] Removing {len(leftover)} stale tmux session(s)")
        for session in leftover:
            subprocess.run(["tmux", "kill-session", "-t", session],
                           capture_output=True)

    init_state()
    print(f"[*] Scope: {scope_file}")
    print(f"[*] Recon mode: {recon_mode}")

    requested = args.start
    if requested is not None:
        unknown = [name for name in requested
                   if name not in stage_state]
        if unknown:
            print(f"[!] Unknown stage(s): {', '.join(unknown)}")
            return 1
        for name in requested:
            spawn_stage(name)
    else:
        for stage in STAGES:
            if stage["name"] in ("lhfg", "vulnassess", "codesec", "report"):
                stage_state[stage["name"]]["status"] = "queued"
            else:
                if spawn_stage(stage["name"]):
                    print(f"    [+] {stage['name']} started")

    try:
        curses.wrapper(run_tui)
    except KeyboardInterrupt:
        pass
    except curses.error as error:
        print(f"[!] Terminal UI error: {error}")
        return 1
    finally:
        _cleanup()

    print("\n[*] Pipeline stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
