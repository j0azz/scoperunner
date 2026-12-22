#!/usr/bin/env python3
"""
SCOPERUNNER - terminal orchestrator for the BountyFlow pipeline.

Stages:
  discovery  -> discover/update the bug-bounty scope
  recon      -> run on available asset inventories
  lhfg       -> scan available assets as soon as inventories are ready
  vulnassess -> assess available assets without waiting for recon to finish
  report     -> aggregate JSON/JSONL findings

Each stage is isolated in its own tmux session and can be viewed or attached
from the TUI.
"""

from __future__ import annotations

import argparse
import atexit
import errno
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Iterable

from worker_pool import (
    JOB_DELAY_SECONDS,
    STAGE_TARGET_COUNTS,
    TOOL_QUEUE_COUNTS,
    WORKER_COUNTS,
    set_stage_limit,
    set_tool_job_delay,
    set_worker_limit,
    stage_target_limit,
    stage_tool_limit,
    tool_job_delay,
    worker_limit,
    worker_status as load_worker_status,
)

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


ENGINE_DIR = Path(__file__).resolve().parent
ROOT = ENGINE_DIR
OUTPUT_DIR = ROOT / "output"
STATUS_DIR = OUTPUT_DIR / ".status"
LOG_DIR = ROOT / "logs"
REPORT_DIR = ROOT / "reports"
VENV_PYTHON = (
    Path(
        os.environ.get("BOUNTYFLOW_VENV")
        or os.environ.get("VIRTUAL_ENV")
        or str(Path.home() / ".local" / "share" / "bountyflow" / "venv")
    ) / "bin" / "python"
)
FLAGS_FILE = OUTPUT_DIR / "lhfg" / "FLAGS.json"
TMUX_BASE = "scope"
POLL_INTERVAL = 0.8
APPROVALS_FILE = STATUS_DIR / "approvals.json"
INSIGHTS_FILE = STATUS_DIR / "insights.json"
AGENT_STATE_FILE = STATUS_DIR / "agent_state.json"
WORKFLOW_FILE = STATUS_DIR / "workflow.json"
ASSET_DIR = ROOT / "assets"
ASSET_INVENTORIES = {
    "hackerone_assets.json": "hackerone",
    "bugcrowd_assets.json": "bugcrowd",
}

STAGES = [
    {"name": "discovery", "script": "radar.py", "desc": "Retrieve and update bug-bounty scope", "deps": []},
    {"name": "recon", "script": "recon.py", "desc": "Passive/active recon", "deps": ["assets"]},
    {"name": "lhfg", "script": "lhfg.py", "desc": "Low-hanging-fruit checks", "deps": ["assets"]},
    {"name": "vulnassess", "script": "vulnassess.py", "desc": "Deep vulnerability assessment", "deps": ["assets"]},
    {"name": "codesec", "script": "codesec.py", "desc": "Source and repository security analysis", "deps": ["recon"]},
    {"name": "report", "script": "report.py", "desc": "Aggregate information and confirmed vulnerability reports", "deps": ["vulnassess", "codesec"]},
]


stage_state: dict[str, dict] = {}
subtask_sessions: dict[str, dict] = {}
run_id = ""
resume_mode = False
cleanup_done = False
scope_file = ""
recon_mode = "passive"
current_tab = 0
input_buf = ""
msg = ""
msg_color = 0
detail_subtask: str | None = None
results_view = False
results_view_lines: list[str] = []
results_view_levels: list[list[str]] = []
results_view_level = 0
results_view_scroll = 0
results_view_horizontal = 0
waiting_prompts: dict[str, str] = {}
asset_readiness_cache: tuple[tuple, bool, str] | None = None
worker_view_index: dict[str, int] = {}
panel_stage = "recon"
panel_tool_offset = 0

SUBTASKS = {
    "discovery": [],
    "recon": [
        "subfinder", "amass_passive", "crtsh", "certspotter",
        "theharvester", "whois", "urlscan", "dns_records",
        "dig_reverse", "dnsrecon", "amass_active", "nmap",
        "whatweb", "wafw00f", "testssl",
    ],
    "lhfg": ["subfinder", "httpx", "dnsx", "nuclei"],
    "vulnassess": ["nmap", "nuclei", "katana", "ffuf", "nikto"],
    "report": ["aggregate"],
    "codesec": ["repositories", "python", "javascript", "typescript", "java",
                "go", "rust", "php", "ruby", "c", "cpp", "csharp",
                "kotlin", "swift", "snippets"],
}
WORKER_STAGES = {"recon", "lhfg", "vulnassess"}


def _run(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, stdout=kwargs.pop("capture_output", True) and subprocess.PIPE,
                          stderr=kwargs.pop("stderr", subprocess.PIPE), text=True, **kwargs)


def _descendant_pids(root_pid: int) -> list[int]:
    result = subprocess.run(["ps", "-eo", "pid=,ppid="],
                            capture_output=True, text=True)
    children: dict[int, list[int]] = {}
    if result.returncode:
        return [root_pid]
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) != 2:
            continue
        try:
            pid, parent = map(int, fields)
        except ValueError:
            continue
        children.setdefault(parent, []).append(pid)

    ordered: list[int] = []
    pending = [root_pid]
    while pending:
        parent = pending.pop()
        for child in children.get(parent, []):
            pending.append(child)
            ordered.append(child)
    return ordered + [root_pid]


def _terminate_session(session: str) -> None:
    if shutil.which("tmux") is None:
        return
    pane = _run(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"])
    try:
        root_pid = int(pane.stdout.strip().splitlines()[0])
    except (ValueError, IndexError):
        root_pid = None

    if root_pid:
        pids = _descendant_pids(root_pid)
        for pid in reversed(pids):
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        time.sleep(0.4)
        for pid in reversed(pids):
            try:
                os.kill(pid, 0)
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
    subprocess.run(["tmux", "kill-session", "-t", session],
                   capture_output=True)


def _sessions_for_run(identifier: str) -> list[str]:
    if not identifier or shutil.which("tmux") is None:
        return []
    result = _run(["tmux", "list-sessions", "-F", "#{session_name}"])
    prefix = f"{TMUX_BASE}_{identifier}_"
    return [line.strip() for line in result.stdout.splitlines()
            if line.strip().startswith(prefix)]


def save_workflow() -> None:
    if not run_id:
        return
    save_json(WORKFLOW_FILE, {
        "run_id": run_id,
        "scope": scope_file,
        "recon_mode": recon_mode,
        "updated_at": datetime.now().isoformat(),
        "sessions": sorted(
            {
                state["tmux_session"] for state in stage_state.values()
                if state.get("tmux_session")
            } | {
                state["session"] for state in subtask_sessions.values()
                if state.get("session")
            }
        ),
        "subtasks": subtask_sessions,
        "stages": {
            name: {
                "status": state["status"],
                "current_task": state["current_task"],
                "session": state.get("tmux_session"),
                "exit_code": state.get("exit_code"),
                "log_file": state.get("log_file"),
                "command": state.get("command"),
                "started_at": (state["started_at"].isoformat()
                               if state.get("started_at") else None),
                "finished_at": (state["finished_at"].isoformat()
                                if state.get("finished_at") else None),
            }
            for name, state in stage_state.items()
        },
    })


def _cleanup() -> None:
    global cleanup_done
    if cleanup_done:
        return
    cleanup_done = True
    sessions = set()
    for state in stage_state.values():
        if state.get("tmux_session"):
            sessions.add(state["tmux_session"])
        if state.get("status") in ("running", "idle", "waiting"):
            state.update({"status": "queued",
                          "current_task": "interrupted; resumable"})
    for state in subtask_sessions.values():
        if state.get("session"):
            sessions.add(state["session"])
        if state.get("status") == "running":
            state.update({"status": "interrupted; resumable",
                          "session": None})
    workflow = load_json(WORKFLOW_FILE, {})
    for session in workflow.get("sessions", []):
        sessions.add(session)
    for session in sessions:
        _terminate_session(session)
    for state in stage_state.values():
        state["tmux_session"] = None
    save_workflow()


atexit.register(_cleanup)


def init_state() -> None:
    global stage_state, subtask_sessions
    stage_state = {
        stage["name"]: {
            "status": "pending",
            "pid": None,
            "tmux_session": None,
            "exit_code": None,
            "log_file": None,
            "command": None,
            "current_task": "-",
            "started_at": None,
            "finished_at": None,
        }
        for stage in STAGES
    }
    subtask_sessions = {}


def restore_workflow(resume: bool) -> bool:
    global run_id, recon_mode, resume_mode, subtask_sessions
    saved = load_json(WORKFLOW_FILE, {})
    if (not resume or not isinstance(saved, dict)
            or saved.get("scope") != scope_file
            or not isinstance(saved.get("stages"), dict)):
        if isinstance(saved, dict):
            sessions = set(saved.get("sessions", []))
            sessions.update(_sessions_for_run(saved.get("run_id", "")))
            for session in sessions:
                _terminate_session(session)
        run_id = uuid.uuid4().hex[:10]
        resume_mode = False
        subtask_sessions = {}
        for stage in STAGES:
            for suffix in (".status", ".subtasks.json", ".exit",
                           ".checkpoint.json"):
                path = STATUS_DIR / f"{stage['name']}{suffix}"
                if path.exists():
                    path.unlink()
        confirmed_file = STATUS_DIR / "confirmed_findings.json"
        if confirmed_file.exists():
            confirmed_file.unlink()
        return False

    run_id = saved.get("run_id") or uuid.uuid4().hex[:10]
    resume_mode = True
    recon_mode = saved.get("recon_mode", recon_mode)
    subtask_sessions = {}
    for key, prior in saved.get("subtasks", {}).items():
        subtask_sessions[key] = {
            "status": ("interrupted; resumable"
                       if prior.get("status") == "running"
                       else prior.get("status", "pending")),
            "task": prior.get("task", ""),
            "session": None,
            "exit_code": prior.get("exit_code"),
        }
    for name, state in stage_state.items():
        prior = saved["stages"].get(name, {})
        state["status"] = (
            "done" if name != "discovery" and prior.get("status") == "done"
            else "queued"
        )
        state["current_task"] = (
            prior.get("current_task", "-") if state["status"] == "done"
            else ("restarting recurring discovery" if name == "discovery"
                  else "resuming from checkpoint")
        )
        state["exit_code"] = prior.get("exit_code")
        state["log_file"] = prior.get("log_file")
        state["command"] = prior.get("command")
        state["started_at"] = None
        state["finished_at"] = None
        state["tmux_session"] = None
    sessions = set(saved.get("sessions", []))
    sessions.update(_sessions_for_run(run_id))
    for session in sessions:
        _terminate_session(session)
    save_workflow()
    return True


def has_resumable_workflow(scope: str) -> bool:
    saved = load_json(WORKFLOW_FILE, {})
    if (not isinstance(saved, dict) or saved.get("scope") != scope
            or not isinstance(saved.get("stages"), dict)):
        return False
    return any(
        isinstance(state, dict) and state.get("status") != "done"
        for state in saved["stages"].values()
    )


def confirm_resume(args: argparse.Namespace) -> bool | None:
    available = has_resumable_workflow(scope_file)
    if args.resume:
        if available:
            return True
        print("[!] No resumable workflow matches this scope.")
        return None
    if not available:
        return False
    if not sys.stdin.isatty():
        print("[!] A resumable workflow exists; use --resume to confirm recovery.")
        return None
    try:
        answer = input("[?] Resume the interrupted workflow from checkpoints? [y/N]: ")
    except EOFError:
        print("[!] Resume confirmation was not received; saved checkpoints were kept.")
        return None
    return answer.strip().lower() in ("y", "yes")


def read_status(stage: str) -> str:
    path = STATUS_DIR / f"{stage}.status"
    for attempt in range(3):
        try:
            return path.read_text(
                encoding="utf-8", errors="replace"
            ).strip() or "-"
        except FileNotFoundError:
            return "-"
        except OSError as error:
            if error.errno == errno.ENODATA and attempt < 2:
                time.sleep(0.02 * (attempt + 1))
                continue
            return f"status unavailable: {error}"


def tail_log(path: Path, lines: int = 20) -> list[str]:
    try:
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - 65536))
            content = stream.read().decode("utf-8", errors="replace")
    except OSError as error:
        return [f"Cannot read {path.name}: {error}"]
    result = content.splitlines()
    return result[-lines:] if result else ["(log is empty)"]


def failure_reason(
    stage: str, log_file: str | None, exit_code: int | None
) -> str:
    path = Path(log_file) if log_file else None
    if path is None or not path.is_file():
        candidates = sorted(
            LOG_DIR.glob(f"{stage}_*.log"),
            key=lambda item: item.stat().st_mtime,
        )
        path = candidates[-1] if candidates else None
    if path is None:
        return f"Process exited ({exit_code}); no stage log was created"

    for line in reversed(tail_log(path, 80)):
        detail = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if detail and not detail.startswith("Traceback"):
            return detail[:140]
    return f"Process exited ({exit_code}); {path.name} contains no error details"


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


WAITING_PROMPT_PATTERNS = (
    re.compile(r"\bpassword(?: for [^:]+)?\s*:\s*(?:.*)?$", re.I),
    re.compile(r"\bpassphrase\s*:\s*(?:.*)?$", re.I),
    re.compile(r"\b(?:api\s*key|token|username|user name)\s*:\s*(?:.*)?$", re.I),
    re.compile(
        r"\b(?:enter|please enter|input|provide|type|choose|select|confirm|"
        r"continue|proceed|press)\b.*(?:[:?]|\bto continue)\s*(?:\[[^\]]+\])?$",
        re.I,
    ),
    re.compile(r"\b(?:choice|option|response|value)\b.*[:?>]\s*$", re.I),
    re.compile(r"\b(?:continue|proceed|are you sure)\?\s*(?:\[[^\]]+\])?$", re.I),
    re.compile(r".+\?\s*(?:\[[^\]]+\])?$"),
    re.compile(r"\[(?:y/n|y/N|Y/n|Y/N)\]\s*$"),
)


def detect_waiting_prompt(lines: list[str]) -> str | None:
    for line in reversed(lines):
        text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if not text:
            continue
        if any(pattern.search(text) for pattern in WAITING_PROMPT_PATTERNS):
            return text[:180]
        return None
    return None


def waiting_session_for_tab(tab: int) -> tuple[str, str] | None:
    if not 1 <= tab <= len(STAGES):
        return None
    stage = STAGES[tab - 1]["name"]
    state = stage_state.get(stage, {})
    session = state.get("tmux_session")
    if state.get("status") == "waiting" and session:
        return session, state.get("current_task", "waiting for input")
    for key, subtask in subtask_sessions.items():
        if (key.startswith(f"{stage}/") and subtask.get("status") == "waiting"
                and subtask.get("session")):
            return subtask["session"], subtask.get("task", "waiting for input")
    return None


def restore_stage_after_subtask_wait(stage: str, finished_key: str,
                                    subtask: dict) -> None:
    if any(
        key != finished_key and key.startswith(f"{stage}/")
        and state.get("status") == "waiting"
        for key, state in subtask_sessions.items()
    ):
        return
    stage_state[stage]["status"] = subtask.get("parent_status", "done")
    stage_state[stage]["current_task"] = subtask.get(
        "parent_task", stage_state[stage]["current_task"])


def send_waiting_input(session: str, text: str) -> None:
    if text:
        result = _run(["tmux", "send-keys", "-t", session, "-l", text])
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "Could not send stage input")
    result = _run(["tmux", "send-keys", "-t", session, "Enter"])
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Could not submit stage input")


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
    value = load_json(FLAGS_FILE, [])
    return bool(value)


def set_finding_confirmation(finding_id: str, confirmed: bool) -> bool:
    reports = sorted((ROOT / "reports").glob("final_*/candidates.json"))
    if not reports:
        return False
    candidates = load_json(reports[-1], {})
    rows = candidates.get("candidates", []) if isinstance(candidates, dict) else []
    if not any(item.get("finding_id") == finding_id for item in rows):
        return False
    path = STATUS_DIR / "confirmed_findings.json"
    values = load_json(path, [])
    if not isinstance(values, list):
        values = []
    if confirmed and finding_id not in values:
        values.append(finding_id)
    elif not confirmed:
        values = [value for value in values if value != finding_id]
    save_json(path, values)
    return True


def _python_executable() -> str:
    if sys.prefix != sys.base_prefix:
        return sys.executable
    return (
        str(VENV_PYTHON)
        if VENV_PYTHON.is_file() and os.access(VENV_PYTHON, os.X_OK)
        else sys.executable
    )


def _stage_command(name: str, scope: str, log_file: Path) -> str:
    python_path = _python_executable()
    python = shlex.quote(python_path)
    scope_q = shlex.quote(str(scope))
    log_q = shlex.quote(str(log_file))

    if name == "recon":
        payload = (
            f"{python} {shlex.quote(str(ENGINE_DIR / 'recon.py'))} "
            f"{shlex.quote(str(ROOT / 'assets'))} "
            f"--once --mode {shlex.quote(recon_mode)} --resume"
        )
    elif name == "discovery":
        payload = f"{python} {shlex.quote(str(ENGINE_DIR / 'radar.py'))}"
    elif name == "lhfg":
        payload = f"{python} {shlex.quote(str(ENGINE_DIR / 'lhfg.py'))} {scope_q}"
    elif name == "vulnassess":
        payload = f"{python} {shlex.quote(str(ENGINE_DIR / 'vulnassess.py'))} {scope_q}"
    elif name == "codesec":
        payload = f"{python} {shlex.quote(str(ENGINE_DIR / 'codesec.py'))} {scope_q}"
    elif name == "report":
        payload = f"{python} {shlex.quote(str(ENGINE_DIR / 'report.py'))} {scope_q}"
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
    tool_bin = shlex.quote(str(Path(python_path).parent))
    return f"export PATH={tool_bin}:$PATH; {payload} 2>&1 | tee {log_q}"


def _scope_is_true(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    return str(value or "").strip().lower() in {
        "true", "yes", "1", "in scope", "in-scope", "eligible",
    }


def _asset_is_ready_scope(asset: dict) -> bool:
    value = asset.get("in_scope")
    if value is None:
        fields = asset.get("fields")
        if isinstance(fields, dict):
            normalized = {
                re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_"): item
                for key, item in fields.items()
            }
            for key in ("in_scope", "scope_status", "scope"):
                if key in normalized:
                    value = normalized[key]
                    break
    if not _scope_is_true(value):
        return False

    ready = asset.get("ready_to_scan")
    fields = asset.get("fields")
    if ready is None and isinstance(fields, dict):
        ready = fields.get("ready_to_scan")
    if ready is not None and not _scope_is_true(ready):
        return False

    identifier = str(asset.get("identifier") or "").strip()
    asset_type = str(asset.get("asset_type") or "").strip().lower()
    supported_types = ("url", "domain", "subdomain", "hostname", "wildcard", "web")
    return bool(identifier) and (
        identifier.lower().startswith(("http://", "https://"))
        or identifier.startswith("*.")
        or any(kind in asset_type for kind in supported_types)
    )


def asset_inventory_readiness() -> tuple[bool, str]:
    global asset_readiness_cache
    paths = []
    signature = [("asset_dir", str(ASSET_DIR))]
    stat_errors = []
    for filename in ASSET_INVENTORIES:
        path = ASSET_DIR / filename
        try:
            stat = path.stat()
            signature.append((filename, stat.st_mtime_ns, stat.st_size))
            paths.append((filename, path))
        except FileNotFoundError:
            signature.append((filename, None, None))
        except OSError as error:
            signature.append((filename, "error", str(error)))
            stat_errors.append(f"{filename}: {error}")

    cache_key = tuple(signature)
    if asset_readiness_cache and asset_readiness_cache[0] == cache_key:
        return asset_readiness_cache[1], asset_readiness_cache[2]

    if stat_errors:
        result = (False, "cannot inspect asset inventory: " + "; ".join(stat_errors))
        asset_readiness_cache = (cache_key, *result)
        return result
    if not paths:
        result = (False, f"waiting for asset inventory JSON in {ASSET_DIR}")
        asset_readiness_cache = (cache_key, *result)
        return result

    candidate_count = 0
    for filename, path in paths:
        platform = ASSET_INVENTORIES[filename]
        try:
            inventory = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            result = (False, f"{filename}: asset inventory is not ready: {error}")
            asset_readiness_cache = (cache_key, *result)
            return result
        if (not isinstance(inventory, dict)
                or inventory.get("schema") != "bountyflow.bbp-site-assets.v1"
                or inventory.get("site") != platform
                or not isinstance(inventory.get("programs"), dict)):
            result = (False, f"{filename}: invalid BBP asset inventory schema")
            asset_readiness_cache = (cache_key, *result)
            return result
        for record in inventory["programs"].values():
            if not isinstance(record, dict) or record.get("status") == "failed":
                continue
            assets = record.get("assets", [])
            if isinstance(assets, list):
                candidate_count += sum(
                    1 for asset in assets
                    if isinstance(asset, dict) and _asset_is_ready_scope(asset)
                )

    if candidate_count:
        result = (True, f"{candidate_count} ready in-scope web assets")
    else:
        result = (False, "asset inventories contain no ready in-scope web assets")
    asset_readiness_cache = (cache_key, *result)
    return result


def dependency_ready(name: str) -> bool:
    if name == "assets":
        return asset_inventory_readiness()[0]
    if name not in stage_state:
        return False
    status = stage_state[name]["status"]
    return status in (("idle", "done") if name == "discovery" else ("done",))


def dependency_wait_reason(names: list[str]) -> str:
    if "assets" in names:
        return asset_inventory_readiness()[1]
    return f"waiting for completed dependencies: {', '.join(names)}"


def spawn_stage(name: str) -> bool:
    state = stage_state[name]
    if state["status"] in ("running", "idle", "waiting"):
        return False

    info = next(stage for stage in STAGES if stage["name"] == name)
    pending = [dep for dep in info["deps"] if not dependency_ready(dep)]
    if pending:
        state["current_task"] = dependency_wait_reason(pending)
        return False

    script = info["script"]
    if not script or not (ENGINE_DIR / script).exists():
        state.update({"status": "failed", "current_task": f"missing {script}",
                      "finished_at": datetime.now()})
        write_status(name, f"failed: missing {script}")
        return False

    if name == "lhfg" and script and (ENGINE_DIR / script).stat().st_size == 0:
        state.update({"status": "failed",
                      "current_task": "lhfg.py is empty",
                      "finished_at": datetime.now()})
        write_status(name, "failed: lhfg.py is empty")
        return False

    session = f"{TMUX_BASE}_{run_id}_{name}"
    if tmux_session_exists(session):
        _terminate_session(session)
        time.sleep(0.2)

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOG_DIR / f"{name}_{datetime.now():%Y%m%d_%H%M%S}.log"
    exit_file = STATUS_DIR / f"{name}.exit"
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    exit_file.unlink(missing_ok=True)

    command = _stage_command(name, scope_file, log_file)
    state["log_file"] = str(log_file)
    state["command"] = command
    wrapper = (
        f"cd {shlex.quote(str(ROOT))}; "
        f"export BOUNTYFLOW_WORKER_CONFIG="
        f"{shlex.quote(str(STATUS_DIR / 'worker_config.json'))}; "
        f"export BOUNTYFLOW_RUN_ID={shlex.quote(run_id)} "
        f"BOUNTYFLOW_RESUME={'1' if resume_mode else '0'}; "
        f"set -o pipefail; {command}; rc=$?; "
        f"printf '%s' \"$rc\" > {shlex.quote(str(exit_file))}"
    )

    try:
        result = _run(["tmux", "new-session", "-d", "-s", session,
                       "-x", "200", "-y", "50", "bash", "-lc", wrapper])
        if result.returncode != 0:
            reason = result.stderr.strip() or result.stdout.strip()
            state.update({
                "status": "failed",
                "finished_at": datetime.now(),
                "current_task": (
                    f"tmux launch failed: {reason[:140]}"
                    if reason else f"tmux launch exited {result.returncode}"
                ),
            })
            write_status(name, state["current_task"])
            save_workflow()
            return False
        _run(["tmux", "set-option", "-t", session, "remain-on-exit", "on"])
    except (OSError, subprocess.SubprocessError) as error:
        state.update({
            "status": "failed",
            "finished_at": datetime.now(),
            "current_task": f"tmux launch failed: {str(error)[:140]}",
        })
        write_status(name, state["current_task"])
        save_workflow()
        return False

    time.sleep(0.15)
    _run(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"])
    _, pane_pid = tmux_pane_state(session)
    state.update({
        "status": "running",
        "tmux_session": session,
        "pid": pane_pid,
        "exit_code": None,
        "log_file": str(log_file),
        "started_at": datetime.now(),
        "finished_at": None,
        "current_task": f"starting {script or 'report'}",
    })
    write_status(name, f"starting {script or 'report'}")
    save_workflow()
    return True


def spawn_subtask(stage: str, subtask: str) -> tuple[bool, str]:
    if stage not in stage_state:
        return False, f"Unknown stage: {stage}"
    if subtask not in SUBTASKS.get(stage, []):
        return False, f"Unknown or non-isolated subtask: {stage}/{subtask}"
    if stage == "discovery":
        return False, "radar.py runs as one continuous process; platform subtasks are not isolated"
    if stage_state[stage]["status"] in ("running", "waiting"):
        return False, f"{stage} is already running; stop it before starting an isolated subtask"
    dependencies = next(item["deps"] for item in STAGES if item["name"] == stage)
    pending = [dep for dep in dependencies if not dependency_ready(dep)]
    if pending:
        return False, f"{stage}: {dependency_wait_reason(pending)}"

    key = f"{stage}/{subtask}"
    current = subtask_sessions.get(key, {})
    if current.get("status") == "running":
        return False, f"{key} is already running"

    python = _python_executable()
    if stage == "recon":
        command = [
            python, str(ENGINE_DIR / "recon.py"),
            str(ROOT / "assets"),
            "--once", "--mode", recon_mode, "--tool", subtask,
        ]
        if resume_mode:
            command.append("--resume")
    elif stage == "lhfg":
        command = [python, str(ENGINE_DIR / "lhfg.py"), scope_file,
                   "--tool", subtask]
    elif stage == "vulnassess":
        command = [python, str(ENGINE_DIR / "vulnassess.py"), scope_file,
                   "--tool", subtask]
    elif stage == "codesec":
        command = [python, str(ENGINE_DIR / "codesec.py"), scope_file,
                   "--language", subtask]
    elif stage == "report" and subtask == "aggregate":
        return (spawn_stage("report"),
                "report started" if stage_state["report"]["status"] == "running"
                else "report failed to start")
    else:
        return False, f"No isolated runner for {key}"

    session_part = re.sub(r"[^A-Za-z0-9_-]", "_", subtask)
    session = f"{TMUX_BASE}_{run_id}_{stage}_{session_part}"
    exit_file = STATUS_DIR / f"{stage}.{session_part}.exit"
    exit_file.unlink(missing_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOG_DIR / (
        f"{stage}_{session_part}_{datetime.now():%Y%m%d_%H%M%S}.log"
    )
    payload = shlex.join(command)
    wrapper = (
        f"cd {shlex.quote(str(ROOT))}; "
        f"export BOUNTYFLOW_WORKER_CONFIG="
        f"{shlex.quote(str(STATUS_DIR / 'worker_config.json'))}; "
        f"export BOUNTYFLOW_RUN_ID={shlex.quote(run_id)} "
        f"BOUNTYFLOW_RESUME={'1' if resume_mode else '0'}; "
        f"set -o pipefail; {payload} 2>&1 | tee {shlex.quote(str(log_file))}; "
        f"rc=$?; printf '%s' \"$rc\" > {shlex.quote(str(exit_file))}"
    )
    result = _run(["tmux", "new-session", "-d", "-s", session,
                   "-x", "200", "-y", "50", "bash", "-lc", wrapper])
    if result.returncode:
        return False, result.stderr.strip() or f"Could not start {key}"

    _run(["tmux", "set-option", "-t", session, "remain-on-exit", "on"])
    subtask_sessions[key] = {
        "status": "running",
        "task": "starting",
        "command": command,
        "parent_status": stage_state[stage]["status"],
        "parent_task": stage_state[stage]["current_task"],
        "session": session,
        "exit_code": None,
        "exit_file": str(exit_file),
        "started_at": datetime.now().isoformat(),
    }
    save_subtask(stage, subtask, "running", "starting")
    save_workflow()
    return True, f"{key} started"


def kill_stage(name: str) -> bool:
    state = stage_state[name]
    if state["status"] not in ("running", "idle", "waiting", "queued"):
        return False

    session = state["tmux_session"]
    if session and tmux_session_exists(session):
        _terminate_session(session)

    state.update({
        "status": "killed",
        "finished_at": datetime.now(),
        "current_task": "killed",
    })
    write_status(name, "killed")
    save_workflow()
    return True


def update_statuses() -> None:
    global msg, msg_color

    subtask_changed = False
    for key, state in subtask_sessions.items():
        if state.get("status") not in ("running", "waiting"):
            continue
        session = state.get("session")
        dead, _ = tmux_pane_state(session) if session else (True, None)
        exit_file = Path(state.get("exit_file", ""))
        exit_code = None
        if exit_file.is_file():
            try:
                exit_code = int(exit_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                pass
        if dead or not tmux_session_exists(session):
            if session:
                waiting_prompts.pop(session, None)
            status = "done" if exit_code == 0 else "failed"
            state.update({
                "status": status,
                "task": "finished" if status == "done" else f"exit {exit_code}",
                "exit_code": exit_code,
                "session": None,
                "finished_at": datetime.now().isoformat(),
            })
            stage, subtask = key.split("/", 1)
            save_subtask(stage, subtask, status, state["task"])
            restore_stage_after_subtask_wait(stage, key, state)
            subtask_changed = True
        else:
            prompt = detect_waiting_prompt(capture_pane(session))
            if prompt:
                waiting_prompts[session] = prompt
                state.update({
                    "status": "waiting",
                    "task": f"waiting for input: {prompt}",
                })
                stage, subtask = key.split("/", 1)
                stage_state[stage].update({
                    "status": "waiting",
                    "current_task": f"{subtask} waiting for input: {prompt}",
                })
                save_subtask(stage, subtask, "waiting", state["task"])
                subtask_changed = True
                continue
            waiting_prompts.pop(session, None)
            if state.get("status") == "waiting":
                state["status"] = "running"
                state["task"] = "resuming after input"
            stage, subtask = key.split("/", 1)
            restore_stage_after_subtask_wait(stage, key, state)
            if state.get("task") == "resuming after input":
                save_subtask(stage, subtask, "running", state["task"])
            progress = load_subtasks(stage).get(subtask, {})
            if progress:
                state["task"] = progress.get("task", state.get("task", "running"))
                subtask_changed = True

    for name, state in stage_state.items():
        prior_status = state["status"]
        status_file_task = read_status(name)
        if name == "discovery" and state["status"] in ("running", "idle"):
            if status_file_task.startswith("idle:"):
                state["status"] = "idle"
                state["current_task"] = status_file_task.partition(":")[2].strip()
            elif status_file_task.startswith("running:"):
                state["status"] = "running"
                state["current_task"] = status_file_task.partition(":")[2].strip()
        elif (status_file_task and status_file_task not in ("-", "starting")
              and state["status"] in ("running", "waiting")):
            state["current_task"] = status_file_task

        if state["status"] not in ("running", "idle", "waiting"):
            continue
        session = state["tmux_session"]
        if (state["status"] == "waiting" and not session
                and any(
                    key.startswith(f"{name}/")
                    and subtask.get("status") == "waiting"
                    for key, subtask in subtask_sessions.items()
                )):
            continue
        dead, _ = tmux_pane_state(session) if session else (False, None)
        exit_file = STATUS_DIR / f"{name}.exit"
        exit_code = None
        if exit_file.exists():
            try:
                exit_code = int(exit_file.read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                pass

        if dead or not session or not tmux_session_exists(session):
            if session:
                waiting_prompts.pop(session, None)
            state["exit_code"] = exit_code
            state["finished_at"] = datetime.now()
            if exit_code == 0:
                state["status"] = "done"
                state["current_task"] = "finished"
            else:
                state["status"] = "failed"
                state["current_task"] = failure_reason(
                    name, state.get("log_file"), exit_code
                )
            write_status(name, state["current_task"])
            state["tmux_session"] = None
            save_workflow()

        else:
            task = read_status(name)
            prompt = detect_waiting_prompt(capture_pane(session))
            if prompt:
                waiting_prompts[session] = prompt
                state["status"] = "waiting"
                state["current_task"] = f"waiting for input: {prompt}"
            else:
                waiting_prompts.pop(session, None)
                if state["status"] == "waiting":
                    state["status"] = "running"
            if (state["status"] == "running" and name != "discovery"
                    and task and task != "-"):
                state["current_task"] = task
            if state["status"] != prior_status:
                save_workflow()

    for stage in STAGES:
        name = stage["name"]
        state = stage_state[name]
        if state["status"] != "queued":
            continue
        pending = [
            dep for dep in stage["deps"] if not dependency_ready(dep)
        ]
        if pending:
            state["current_task"] = dependency_wait_reason(pending)
            continue
        if spawn_stage(name):
            msg = f"[auto] {name} started"
            msg_color = 0
    if subtask_changed:
        save_workflow()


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


def _result_file_lines(path: Path) -> list[str]:
    if path.suffix.lower() == ".json":
        value = load_json(path, None)
        if value is None:
            return [f"{path.name}: unavailable or invalid JSON"]
        lines = [f"{path.name}"]
        if isinstance(value, dict):
            for key in ("count", "target_count", "asset_count"):
                if key in value:
                    lines.append(f"  {key}: {value[key]}")
            for key in ("findings", "vulnerabilities", "candidates",
                        "repositories", "programs", "tools"):
                entries = value.get(key)
                if isinstance(entries, list):
                    lines.append(f"  {key}: {len(entries)}")
                    for entry in entries[:3]:
                        if isinstance(entry, dict):
                            label = (entry.get("title") or entry.get("name")
                                     or entry.get("identifier")
                                     or entry.get("finding_id") or entry.get("url"))
                            if label:
                                lines.append(f"    - {label}")
                elif isinstance(entries, dict):
                    lines.append(f"  {key}: {len(entries)}")
        elif isinstance(value, list):
            lines.append(f"  entries: {len(value)}")
            for entry in value[:3]:
                if isinstance(entry, dict):
                    label = entry.get("title") or entry.get("identifier")
                    if label:
                        lines.append(f"    - {label}")
        return lines
    if path.suffix.lower() == ".jsonl":
        try:
            rows = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            return [f"{path.name}: {error}"]
        return [f"{path.name}: {len(rows)} records", *[
            f"  {line[:180]}" for line in rows[-3:]
        ]]
    return [path.name, *[f"  {line}" for line in tail_log(path, 4)]]


def _latest_stage_report_files(stage: str) -> list[Path]:
    if not REPORT_DIR.exists():
        return []
    run_dirs = sorted(
        (path for path in REPORT_DIR.iterdir()
         if path.is_dir() and path.name[:8].isdigit()
         and not path.name.startswith("final_")),
        key=lambda path: path.stat().st_mtime,
    )
    if not run_dirs:
        return []
    latest = run_dirs[-1]
    return sorted(
        path for path in latest.rglob("*")
        if path.is_file() and (
            path.suffix.lower() in (".json", ".jsonl", ".xml", ".txt")
        )
    )[-8:]


def collect_tab_results(tab: int) -> list[str]:
    if tab == 0:
        lines = ["Pipeline results"]
        lines.extend(
            f"{item['name']}: {stage_state[item['name']]['status']} - "
            f"{stage_state[item['name']]['current_task']}"
            for item in STAGES
        )
        final_dirs = sorted(
            (path for path in (ROOT / "reports").glob("final_*")
             if path.is_dir()),
            key=lambda path: path.stat().st_mtime,
        )
        if final_dirs:
            lines.append(f"Latest report: {final_dirs[-1].name}")
            for name in ("informational.json", "vulnerabilities.json",
                         "candidates.json"):
                path = final_dirs[-1] / name
                if path.is_file():
                    lines.extend(_result_file_lines(path))
        return lines

    if tab == len(STAGES) + 1:
        lines = ["Autonomous results"]
        for item in load_insights()[-10:]:
            lines.append(
                f"{item.get('type', 'info')}: {item.get('message', '')}"
            )
        if len(lines) == 1:
            lines.append("No autonomous insights recorded.")
        return lines

    if not 1 <= tab <= len(STAGES):
        return ["No results for this tab."]
    stage = STAGES[tab - 1]["name"]
    lines = [f"{stage} results"]

    if stage == "discovery":
        inventories = [
            load_json(ROOT / "assets" / "hackerone_assets.json", {}),
            load_json(ROOT / "assets" / "bugcrowd_assets.json", {}),
        ]
        available = [
            inventory for inventory in inventories
            if isinstance(inventory, dict)
            and inventory.get("schema") == "bountyflow.bbp-site-assets.v1"
        ]
        if not available:
            return lines + ["No Radar asset inventory yet."]
        for inventory in available:
            site_name = inventory.get("site", "unknown")
            programs = inventory.get("programs", {})
            if not isinstance(programs, dict):
                continue
            assets = sum(
                len(record.get("assets", []))
                for record in programs.values() if isinstance(record, dict)
            )
            lines.append(f"{site_name}: {len(programs)} programs, {assets} assets")
            for slug, record in list(programs.items())[:4]:
                if isinstance(record, dict):
                    lines.append(
                        f"  {slug}: {record.get('asset_count', 0)} assets "
                        f"({record.get('status', 'unknown')})"
                    )
        return lines

    if stage == "recon":
        inventory = load_json(STATUS_DIR / "recon.tool_inventory.json", {})
        if isinstance(inventory, dict):
            lines.append(
                f"Targets: {inventory.get('target_count', 0)}; "
                f"mode: {inventory.get('mode', 'unknown')}"
            )
            filters = inventory.get("asset_filter", {})
            if filters:
                lines.append(f"Asset filter: {filters}")
        subtasks = load_json(STATUS_DIR / "recon.subtasks.json", {})
        if isinstance(subtasks, dict):
            lines.extend(
                f"{tool}: {entry.get('status')} - {entry.get('task', '')}"
                for tool, entry in list(subtasks.items())[-10:]
                if isinstance(entry, dict)
            )
        return lines if len(lines) > 1 else lines + ["No recon outputs yet."]

    if stage == "lhfg":
        flags = load_json(FLAGS_FILE, None)
        if isinstance(flags, list):
            lines.append(f"Findings: {len(flags)}")
            for item in flags[:10]:
                if isinstance(item, dict):
                    lines.append(
                        f"{item.get('severity', 'unknown')}: "
                        f"{item.get('name') or item.get('template-id') or item.get('url', '')}"
                    )
        targets = OUTPUT_DIR / "lhfg" / "targets.txt"
        if targets.is_file():
            lines.extend(_result_file_lines(targets))
        return lines if len(lines) > 1 else lines + ["No LHFG outputs yet."]

    if stage == "vulnassess":
        paths = _latest_stage_report_files(stage)
        for path in paths:
            lines.extend(_result_file_lines(path))
        return lines if len(lines) > 1 else lines + ["No assessment reports yet."]

    if stage == "codesec":
        root = ROOT / "reports" / "codesec"
        paths = sorted(
            (path for path in root.rglob("*")
             if path.is_file() and path.suffix.lower() in (".json", ".jsonl", ".txt")),
            key=lambda path: path.stat().st_mtime,
        )[-12:] if root.exists() else []
        for path in paths:
            lines.extend(_result_file_lines(path))
        return lines if len(lines) > 1 else lines + ["No CodeSec reports yet."]

    if stage == "report":
        dirs = sorted(
            (path for path in (ROOT / "reports").glob("final_*")
             if path.is_dir()),
            key=lambda path: path.stat().st_mtime,
        )
        if dirs:
            lines.append(f"Latest report: {dirs[-1].name}")
            for name in ("informational.json", "vulnerabilities.json",
                         "candidates.json"):
                path = dirs[-1] / name
                if path.is_file():
                    lines.extend(_result_file_lines(path))
        return lines if len(lines) > 1 else lines + ["No final reports yet."]

    return lines + ["No results available."]


def _read_jsonl(path: Path) -> list[dict]:
    records = []
    try:
        with path.open(encoding="utf-8") as source:
            for line in source:
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    records.append(value)
    except OSError:
        return []
    return records


def _execution_records(stage: str) -> list[dict]:
    records = []
    if stage == "discovery":
        for platform in ("hackerone", "bugcrowd"):
            inventory = load_json(ASSET_DIR / f"{platform}_assets.json", {})
            programs = inventory.get("programs", {}) if isinstance(inventory, dict) else {}
            if not isinstance(programs, dict):
                continue
            for slug, record in programs.items():
                if not isinstance(record, dict):
                    continue
                url = record.get("asset_source")
                records.append({
                    "procedure": f"{platform}/{slug} asset CSV fetch",
                    "status": record.get("status", "unknown"),
                    "targets": [slug],
                    "command": f"GET {url}" if url else None,
                    "detail": f"{record.get('asset_count', 0)} in-scope assets",
                    "timestamp": record.get("updated_at", ""),
                })
        return records

    if stage == "recon":
        records = _read_jsonl(STATUS_DIR / "recon.commands.jsonl")
        current_paths = [STATUS_DIR / "recon.current_command.json"]
        current_paths.extend(STATUS_DIR.glob("recon.current_command.*.json"))
        for path in current_paths:
            current = load_json(path, None)
            if isinstance(current, dict):
                records.append(current)
    elif stage == "lhfg":
        roots = [OUTPUT_DIR / "lhfg" / "results"]
        for root in roots:
            if root.exists():
                for path in root.rglob("*.run.json"):
                    value = load_json(path, {})
                    if isinstance(value, dict):
                        value.setdefault("procedure", value.get("tool", path.parent.name))
                        value.setdefault("detail", path.name)
                        value.setdefault("status", (
                            "done" if value.get("exit_code") == 0 else "failed"
                        ))
                        records.append(value)
    elif stage == "vulnassess":
        date_dirs = sorted(
            (path for path in REPORT_DIR.iterdir()
             if path.is_dir() and path.name[:8].isdigit()),
            key=lambda path: path.stat().st_mtime,
        ) if REPORT_DIR.exists() else []
        if date_dirs:
            root = date_dirs[-1] / "vulnassess" / "results"
            if root.exists():
                for path in root.rglob("*.run.json"):
                    value = load_json(path, {})
                    if isinstance(value, dict):
                        value.setdefault("procedure", value.get("tool", path.parent.name))
                        value.setdefault("detail", path.name)
                        value.setdefault("status", (
                            "done" if value.get("exit_code") == 0 else "failed"
                        ))
                        records.append(value)
    elif stage == "codesec":
        root = REPORT_DIR / "codesec"
        if root.exists():
            for path in root.rglob("*.json"):
                value = load_json(path, {})
                if not isinstance(value, dict):
                    continue
                if "command" not in value and value.get("runner"):
                    value["command"] = [
                        sys.executable, value["runner"],
                        value.get("source", ""), value.get("report", ""),
                    ]
                if value.get("command"):
                    value.setdefault(
                        "procedure",
                        f"{value.get('program', path.parent.name)}/"
                        f"{value.get('language', path.stem)}",
                    )
                    value.setdefault("detail", path.name)
                    value.setdefault("status", (
                        "done" if value.get("exit_code") == 0 else "failed"
                    ))
                    records.append(value)

    for key, subtask in subtask_sessions.items():
        if key.startswith(f"{stage}/") and subtask.get("command"):
            records.append({
                "procedure": key,
                "status": subtask.get("status", "unknown"),
                "targets": [],
                "command": subtask["command"],
                "detail": subtask.get("task", ""),
                "timestamp": subtask.get("started_at", ""),
            })

    state = stage_state.get(stage, {})
    stage_command = state.get("command")
    if stage_command and not any(item.get("command") == stage_command for item in records):
        records.append({
            "procedure": f"{stage} stage process",
            "status": state.get("status", "unknown"),
            "targets": [],
            "command": stage_command,
            "detail": state.get("current_task", ""),
            "timestamp": "",
        })
    return records


def collect_tab_result_levels(tab: int) -> list[list[str]]:
    summary = collect_tab_results(tab)
    if tab == 0:
        stages = [stage["name"] for stage in STAGES]
        records = [
            record
            for name in stages
            for record in _execution_records(name)
        ]
    elif tab == len(STAGES) + 1:
        records = []
        for entry in load_insights():
            if isinstance(entry, dict):
                records.append({
                    "procedure": entry.get("type", "insight"),
                    "status": "recorded",
                    "targets": [entry.get("source_target", "")],
                    "command": entry.get("command"),
                    "detail": entry.get("message", ""),
                })
        for entry in pending_approvals():
            if isinstance(entry, dict):
                records.append({
                    "procedure": entry.get("tool", "approval"),
                    "status": entry.get("status", "pending"),
                    "targets": [entry.get("target", "")],
                    "command": entry.get("command"),
                    "detail": entry.get("id", ""),
                })
    elif 1 <= tab <= len(STAGES):
        stage = STAGES[tab - 1]["name"]
        records = _execution_records(stage)
    else:
        records = []

    if not records:
        return [
            summary,
            ["Procedures", "No execution records available."],
            ["Executions", "No execution records available."],
            ["Exact commands / requests", "No command was recorded for this tab yet."],
        ]

    records.sort(key=lambda item: str(
        item.get("timestamp") or item.get("updated_at")
        or item.get("started_at") or ""
    ))
    by_procedure: dict[str, list[dict]] = {}
    for record in records:
        procedure = str(record.get("procedure") or record.get("tool") or "procedure")
        by_procedure.setdefault(procedure, []).append(record)

    procedures = ["Procedures"]
    for procedure, entries in sorted(by_procedure.items()):
        latest = entries[-1]
        procedures.append(
            f"{procedure}: {len(entries)} execution(s); "
            f"latest status={latest.get('status', 'unknown')}"
        )

    executions = ["Executions"]
    for index, record in enumerate(records, 1):
        targets = record.get("targets", [])
        target_text = ", ".join(str(item) for item in targets if item) or "n/a"
        detail = record.get("detail", "")
        executions.append(
            f"{index}. {record.get('procedure', record.get('tool', 'procedure'))} | "
            f"{record.get('status', 'unknown')} | targets: {target_text}"
            + (f" | {detail}" if detail else "")
        )

    commands = ["Exact commands / requests"]
    for index, record in enumerate(records, 1):
        command = record.get("command")
        if isinstance(command, (list, tuple)):
            command_text = shlex.join([str(part) for part in command])
        elif command:
            command_text = str(command)
        else:
            command_text = "(not recorded for this execution)"
        target_text = ", ".join(
            str(item) for item in record.get("targets", []) if item
        ) or "n/a"
        commands.append(
            f"{index}. {record.get('procedure', record.get('tool', 'procedure'))} "
            f"[{record.get('status', 'unknown')}; target={target_text}]"
        )
        commands.append(f"   {command_text}")

    return [summary, procedures, executions, commands]


def handle_command(command: str) -> tuple[str, int] | None:
    global current_tab, recon_mode, detail_subtask, panel_stage
    global panel_tool_offset
    global results_view, results_view_lines, results_view_levels
    global results_view_level, results_view_scroll, results_view_horizontal
    parts = shlex.split(command)
    if not parts:
        return None
    action = parts[0].lower()

    if action in ("r", "results"):
        results_view = not results_view
        if results_view:
            results_view_levels = collect_tab_result_levels(current_tab)
            results_view_level = 0
            results_view_scroll = 0
            results_view_horizontal = 0
            results_view_lines = results_view_levels[results_view_level]
        else:
            results_view_levels = []
            results_view_level = 0
            results_view_scroll = 0
            results_view_horizontal = 0
            results_view_lines = []
        return (
            "Showing current-tab results" if results_view else "Results view closed",
            curses.color_pair(3),
        )
    if results_view:
        results_view = False
        results_view_lines = []
        results_view_levels = []
        results_view_level = results_view_scroll = 0

    if action in ("quit", "exit", "q"):
        raise KeyboardInterrupt

    if action == "start":
        names = parts[1:]
        if not names:
            for state in stage_state.values():
                if state["status"] == "pending":
                    state["status"] = "queued"
            update_statuses()
            pending = [stage["name"] for stage in STAGES
                       if stage_state[stage["name"]]["status"]
                       in ("pending", "queued")]
            return (
                "Pending stages will start when dependencies complete"
                if pending else "No pending stages to start",
                curses.color_pair(3 if pending else 5),
            )
        if len(names) >= 2 and names[0] in stage_state:
            started, detail = spawn_subtask(names[0], names[1])
            return detail, curses.color_pair(2 if started else 4)
        for name in names:
            if name not in stage_state:
                return f"Unknown stage: {name}", curses.color_pair(4)
            state = stage_state[name]
            if state["status"] in ("running", "idle", "waiting"):
                return f"{name} is already running", curses.color_pair(4)
            info = next(stage for stage in STAGES if stage["name"] == name)
            pending = [dep for dep in info["deps"]
                       if not dependency_ready(dep)]
            if pending:
                return (
                    f"{name}: {dependency_wait_reason(pending)}",
                    curses.color_pair(4),
                )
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
            key = f"{name}/{subtask}"
            if name == "report" and subtask == "aggregate":
                return (("report stopped" if kill_stage("report")
                         else "report is not running"),
                        curses.color_pair(4))
            subtask_state = subtask_sessions.get(key, {})
            if not subtask_state.get("session"):
                return f"Unknown subtask: {name}/{subtask}", curses.color_pair(4)
            _terminate_session(subtask_state["session"])
            subtask_state.update({
                "status": "stopped",
                "task": "stopped by user",
                "session": None,
            })
            save_subtask(name, subtask, "stopped", "stopped by user")
            save_workflow()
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
        if state["status"] not in ("running", "idle", "waiting") or not session or not tmux_session_exists(session):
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
            if name == "report" and subtask == "aggregate":
                state = stage_state[name]
                return (f"report/aggregate: {state['status']} - "
                        f"{state['current_task']}", curses.color_pair(3))
            active = subtask_sessions.get(f"{name}/{subtask}", {})
            status = active.get("status", subtask_state.get("status", "pending"))
            task = active.get("task", subtask_state.get("task", "not started"))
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
        stage_log = stage_state.get(name, {}).get("log_file")
        files = sorted(LOG_DIR.glob(f"{name}_*.log"))
        path = Path(stage_log) if stage_log else (files[-1] if files else None)
        if path is None or not path.is_file():
            return f"No logs for {name}", curses.color_pair(5)
        if name in stage_state:
            current_tab = next(
                index for index, stage in enumerate(STAGES, 1)
                if stage["name"] == name
            )
            detail_subtask = None
        tail = tail_log(path, count)
        return f"{name} log {path.name}: {tail[-1][:100]}", curses.color_pair(7)

    if action == "flags":
        value = load_json(FLAGS_FILE, None)
        if not isinstance(value, list):
            return "No findings yet", curses.color_pair(5)
        critical = sum(1 for finding in value
                        if finding.get("severity") == "critical")
        high = sum(1 for finding in value
                   if finding.get("severity") == "high")
        return f"{len(value)} findings ({critical} critical, {high} high)", curses.color_pair(5)

    if action in ("confirm", "unconfirm"):
        if len(parts) < 2:
            return f"Usage: {action} <finding-id>", curses.color_pair(5)
        confirmed = action == "confirm"
        if not set_finding_confirmation(parts[1], confirmed):
            return f"Finding not found in latest report: {parts[1]}", curses.color_pair(4)
        return (f"{parts[1]} {'confirmed' if confirmed else 'unconfirmed'}; "
                "run 'start report' to refresh reports", curses.color_pair(2))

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

    if action in ("workers", ".workers", "it.workers"):
        if current_tab != len(STAGES) + 2:
            return "Configure worker limits in tab 8 (panel)", curses.color_pair(5)
        if len(parts) in (1, 2):
            if len(parts) == 2:
                stage = parts[1].lower()
            elif 1 <= current_tab <= len(STAGES):
                stage = STAGES[current_tab - 1]["name"]
            else:
                return (
                    "Usage: .workers <stage> [tool <10|20|50>]",
                    curses.color_pair(5),
                )
            if stage not in WORKER_STAGES:
                return "Workers are supported for recon, lhfg and vulnassess", curses.color_pair(4)
            values = ", ".join(
                f"{tool}={worker_limit(stage, tool)}"
                for tool in SUBTASKS[stage]
            )
            return f"{stage} worker limits: {values}", curses.color_pair(3)
        if len(parts) != 4:
            return (
                "Usage: .workers <recon|lhfg|vulnassess> "
                "<tool> <10|20|50>",
                curses.color_pair(5),
            )
        stage, tool, raw_count = parts[1].lower(), parts[2].lower(), parts[3]
        if stage not in WORKER_STAGES:
            return "Workers are supported for recon, lhfg and vulnassess", curses.color_pair(4)
        if tool not in SUBTASKS.get(stage, []):
            return f"Unknown tool: {stage}/{tool}", curses.color_pair(4)
        try:
            count = int(raw_count)
        except ValueError:
            return f"Worker count must be one of {WORKER_COUNTS}", curses.color_pair(4)
        if count not in WORKER_COUNTS:
            return f"Worker count must be one of {WORKER_COUNTS}", curses.color_pair(4)
        set_worker_limit(stage, tool, count)
        return (
            f"{stage}/{tool} concurrency set to {count}; "
            "queued targets use the new limit immediately",
            curses.color_pair(2),
        )

    if action == "panel":
        if current_tab != len(STAGES) + 2:
            return "Select the panel stage in tab 8", curses.color_pair(5)
        if len(parts) != 2:
            return "Usage: panel <stage>", curses.color_pair(5)
        stage = parts[1].lower()
        if stage not in {item["name"] for item in STAGES}:
            return f"Unknown stage: {stage}", curses.color_pair(4)
        panel_stage = stage
        panel_tool_offset = 0
        if stage not in WORKER_STAGES:
            return (
                f"{stage} runs serially and has no target-worker controls",
                curses.color_pair(5),
            )
        return f"Panel stage set to {stage}", curses.color_pair(3)

    if action == "limit":
        if current_tab != len(STAGES) + 2:
            return "Configure resource limits in tab 8 (panel)", curses.color_pair(5)
        if len(parts) == 1:
            target_limit = stage_target_limit(panel_stage)
            tool_limit = stage_tool_limit(panel_stage)
            return (
                f"{panel_stage}: targets="
                f"{target_limit if target_limit is not None else 'uncapped'}, "
                f"tools={tool_limit if tool_limit is not None else 'all queues'}",
                curses.color_pair(3),
            )
        if len(parts) not in (4, 5):
            return (
                "Usage: limit <stage> targets <1|2|5|10> | "
                "<stage> tools <1|2|3|5|10|20> | "
                "<stage> <tool> workers <10|20|50> | "
                "<stage> <tool> delay <0|0.25|0.5|1|2|5>",
                curses.color_pair(5),
            )
        stage = parts[1].lower()
        if stage not in WORKER_STAGES:
            return (
                "Limits are adjustable for recon, lhfg and vulnassess; "
                "other stages run serially",
                curses.color_pair(4),
            )
        if len(parts) == 4 and parts[2].lower() in ("targets", "tools"):
            setting = (
                "max_targets" if parts[2].lower() == "targets"
                else "max_tools"
            )
            try:
                count = int(parts[3])
                set_stage_limit(stage, setting, count)
            except ValueError:
                choices = (
                    STAGE_TARGET_COUNTS if setting == "max_targets"
                    else TOOL_QUEUE_COUNTS
                )
                return (
                    f"{parts[2]} limit must be one of {choices}",
                    curses.color_pair(4),
                )
            panel_stage = stage
            panel_tool_offset = 0
            return (
                f"{stage} {parts[2]} limit set to {count}",
                curses.color_pair(2),
            )
        if len(parts) == 5:
            tool = parts[2].lower()
            setting = parts[3].lower()
            if tool not in SUBTASKS.get(stage, []):
                return f"Unknown tool: {stage}/{tool}", curses.color_pair(4)
            if setting == "workers":
                try:
                    count = int(parts[4])
                    set_worker_limit(stage, tool, count)
                except ValueError:
                    return (
                        f"workers must be one of {WORKER_COUNTS}",
                        curses.color_pair(4),
                    )
                panel_stage = stage
                panel_tool_offset = 0
                return (
                    f"{stage}/{tool} workers set to {count}",
                    curses.color_pair(2),
                )
            if setting == "delay":
                try:
                    delay = float(parts[4])
                    set_tool_job_delay(stage, tool, delay)
                except ValueError:
                    return (
                        f"delay must be one of {JOB_DELAY_SECONDS} seconds",
                        curses.color_pair(4),
                    )
                panel_stage = stage
                panel_tool_offset = 0
                return (
                    f"{stage}/{tool} target-job delay set to {delay:g}s",
                    curses.color_pair(2),
                )
        panel_tool_offset = 0
        return (
            "Usage: limit <stage> targets|tools <count> | "
            "<stage> <tool> workers|delay <value>",
            curses.color_pair(5),
        )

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
            "0-8 switch | start [stage...] | start <stage> <subtask> "
            "| stop <stage> [subtask] | detail <stage> [subtask] "
            "| send <stage> <command> | attach <stage> "
            "| view <stage> | status [stage] | logs <stage> [n] | flags "
            "| confirm/unconfirm <finding-id> "
            "| approve/reject <id> | approve-all/reject-all "
            "| .workers <stage> <tool> <10|20|50> "
            "| panel <stage> | limit <stage> targets|tools <count> "
            "| limit <stage> <tool> workers|delay <value> "
            "| .<command> while a stage waits for input "
            "| mode passive|chaos | quit",
            curses.color_pair(7),
        )

    return f"Unknown command: {action}. Type 'help'", curses.color_pair(4)


def tab_labels() -> list[str]:
    labels = ["0 dashboard"]
    labels.extend(f"{index} {stage['name']}"
                  for index, stage in enumerate(STAGES, 1))
    labels.append(f"{len(STAGES) + 1} autonomous")
    labels.append(f"{len(STAGES) + 2} panel")
    return labels


def render_panel_view(stdscr, height: int, width: int) -> None:
    header_row = render_tab_bar(stdscr, 0, width)
    safe_addstr(stdscr, header_row, 2, "RESOURCE LIMITS PANEL",
                curses.color_pair(6) | curses.A_BOLD)
    safe_addstr(stdscr, header_row + 1, 2,
                "-" * min(width - 4, 72), curses.color_pair(6))

    row = header_row + 3
    stage = panel_stage
    if stage in WORKER_STAGES:
        target_limit = stage_target_limit(stage)
        tool_limit = stage_tool_limit(stage)
        safe_addstr(
            stdscr, row, 2,
            f"Stage: {stage} | simultaneous targets: "
            f"{target_limit if target_limit is not None else 'uncapped'} | "
            f"simultaneous tools: "
            f"{tool_limit if tool_limit is not None else 'all queues'}",
            curses.A_BOLD,
        )
        row += 1
        safe_addstr(stdscr, row, 2,
                    f"{'TOOL':<20}{'THREADS / TARGETS':<22}"
                    "MIN GAP BETWEEN TARGET-JOB STARTS (s)",
                    curses.A_BOLD)
        row += 1
        safe_addstr(stdscr, row, 2, "-" * min(width - 4, 76),
                    curses.color_pair(6))
        row += 1
        tools = SUBTASKS[stage]
        visible_count = max(1, min(len(tools), height - header_row - 18))
        max_offset = max(0, len(tools) - visible_count)
        offset = min(panel_tool_offset, max_offset)
        for tool in tools[offset:offset + visible_count]:
            safe_addstr(
                stdscr, row, 2,
                f"{tool:<20}{worker_limit(stage, tool):<22}"
                f"{tool_job_delay(stage, tool):g}",
            )
            row += 1
        if len(tools) > visible_count:
            safe_addstr(
                stdscr, row, 2,
                f"Tools {offset + 1}-{offset + visible_count} of {len(tools)} "
                "(up/down to scroll)",
                curses.color_pair(7),
            )
            row += 1
    else:
        safe_addstr(
            stdscr, row, 2,
            f"Stage: {stage} | this stage currently runs serially "
            "(1 target/tool at a time).",
            curses.A_BOLD,
        )
        row += 1
        safe_addstr(stdscr, row, 2,
                    "No worker-pool tools are configured for this stage.")
        row += 1

    row += 1
    safe_addstr(stdscr, row, 2,
                "Controls cap orchestrator jobs/threads, not a tool's internal request rate or threads.",
                curses.color_pair(5))
    row += 1
    safe_addstr(stdscr, row, 2,
                "The delay spaces target-job starts; it is not an HTTP requests/second throttle.",
                curses.color_pair(5))
    row += 1
    safe_addstr(stdscr, row, 2,
                "Proxy routing is not configurable here; honor program scope and target rate limits.",
                curses.color_pair(5))
    row += 1
    safe_addstr(stdscr, row, 2,
                "Set: limit <stage> targets <1|2|5|10> | "
                "tools <1|2|3|5|10|20>")
    row += 1
    safe_addstr(stdscr, row, 2,
                "Per tool: limit <stage> <tool> workers <10|20|50> | "
                "delay <0|0.25|0.5|1|2|5>")
    row += 1
    safe_addstr(stdscr, row, 2,
                "Select stage: panel <stage> | left/right changes stage")
    row += 1
    safe_addstr(stdscr, row, 2,
                "Discovery, codesec, and report currently run serially.")
    row += 1
    safe_addstr(stdscr, height - 2, 2,
                "Enter a command | up/down: tool list | q: dashboard",
                curses.color_pair(7))
    prompt = "> " + current_input_display()
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def render_tab_bar(stdscr, row: int, width: int) -> int:
    column = 2
    current_row = row
    for index, label in enumerate(tab_labels()):
        if column + len(label) >= width and column > 2:
            current_row += 1
            column = 2
        color = (curses.color_pair(6) | curses.A_REVERSE
                 if index == current_tab else curses.color_pair(7))
        safe_addstr(stdscr, current_row, column, label, color)
        column += len(label) + 2
    return current_row + 1


def stage_worker_records(stage: str) -> list[dict]:
    records = load_worker_status(stage)
    if detail_subtask:
        records = [
            record for record in records
            if record.get("tool") == detail_subtask
        ]
    return records


def current_input_display() -> str:
    waiting = waiting_session_for_tab(current_tab)
    if (waiting and re.search(
            r"password|passphrase|api\s*key|token", waiting[1], re.I)):
        return "*" * len(input_buf)
    return input_buf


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
    header_row = render_tab_bar(stdscr, 2, width)
    safe_addstr(stdscr, header_row, 2, f"{'STAGE':<14}{'STATUS':<14}{'CURRENT TASK'}",
                curses.A_BOLD)

    colors = {
        "pending": curses.color_pair(5),
        "running": curses.color_pair(2) | curses.A_BOLD,
        "idle": curses.color_pair(6),
        "waiting": curses.color_pair(5) | curses.A_BOLD,
        "done": curses.color_pair(3),
        "failed": curses.color_pair(4),
        "killed": curses.color_pair(4),
        "queued": curses.color_pair(7),
    }
    icons = {"pending": "o", "running": "*", "idle": "~", "waiting": "?",
             "done": "+", "failed": "x", "killed": "x", "queued": "~"}

    for index, stage in enumerate(STAGES):
        row = header_row + 1 + index
        name = stage["name"]
        state = stage_state[name]
        status = state["status"]
        safe_addstr(stdscr, row, 2, name.ljust(14))
        safe_addstr(stdscr, row, 16,
                    f"{icons.get(status, '?')} {status:<12}",
                    colors.get(status, curses.color_pair(1)))
        safe_addstr(stdscr, row, 30, state["current_task"])

    findings = load_json(FLAGS_FILE, None)
    row = header_row + 1 + len(STAGES)
    if isinstance(findings, list):
        critical = sum(1 for item in findings
                       if item.get("severity") == "critical")
        safe_addstr(stdscr, row, 2,
                    f"FLAGS: {len(findings)} ({critical} critical)",
                    curses.color_pair(5))
    else:
        safe_addstr(stdscr, row, 2, "FLAGS: none", curses.color_pair(7))
    if row + 1 < height - 1:
        pending = len(pending_approvals())
        state = load_agent_state()
        safe_addstr(stdscr, row + 1, 2,
                    f"AUTONOMOUS: {state.get('total_approvals', 0)} approved, "
                    f"{state.get('total_rejections', 0)} rejected"
                    f"{' - ' + str(pending) + ' pending' if pending else ''}",
                    curses.color_pair(3))

    if msg:
        safe_addstr(stdscr, row + 2, 2, msg, msg_color)
    safe_addstr(stdscr, height - 2, 2, "r: results", curses.color_pair(7))
    prompt = "> " + current_input_display()
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def render_stage_view(stdscr, height: int, width: int, tab: int) -> None:
    global detail_subtask
    stage = STAGES[tab - 1]
    name = stage["name"]
    if detail_subtask and detail_subtask not in SUBTASKS.get(name, []):
        detail_subtask = None
    state = stage_state[name]
    header_row = render_tab_bar(stdscr, 0, width)
    color = {
        "running": curses.color_pair(2) | curses.A_BOLD,
        "waiting": curses.color_pair(5) | curses.A_BOLD,
        "idle": curses.color_pair(6),
        "done": curses.color_pair(3),
        "failed": curses.color_pair(4),
        "killed": curses.color_pair(4),
        "queued": curses.color_pair(5),
    }.get(state["status"], curses.color_pair(1))
    safe_addstr(stdscr, header_row, 0,
                f"  {name} [{state['status']}] {state['current_task']}",
                color)
    safe_addstr(stdscr, header_row + 1, 0, "-" * min(width - 1, 80), curses.color_pair(6))
    session = state["tmux_session"]
    selected = (subtask_sessions.get(f"{name}/{detail_subtask}", {})
                if detail_subtask else {})
    selected_session = selected.get("session")
    aggregate_report = name == "report" and detail_subtask == "aggregate"
    view_session = (session if aggregate_report else
                    selected_session if detail_subtask else session)
    if view_session and tmux_session_exists(view_session):
        lines = capture_pane(view_session)
    elif (not detail_subtask and state["status"] == "failed"
          and state.get("log_file")):
        lines = tail_log(Path(state["log_file"]))
    else:
        lines = [f"[{name}/{detail_subtask} is not running]"
                 if detail_subtask else f"[{name} is not running]"]
    subtasks = load_subtasks(name)
    row = header_row + 2
    if detail_subtask:
        subtask_state = subtasks.get(detail_subtask, {})
        active = subtask_sessions.get(f"{name}/{detail_subtask}", {})
        safe_addstr(stdscr, row, 2,
                    f"SUBTASK {detail_subtask}: "
                    f"{active.get('status', subtask_state.get('status', 'pending'))} - "
                    f"{active.get('task', subtask_state.get('task', 'not started'))}",
                    curses.color_pair(5))
        row += 2
    elif SUBTASKS.get(name):
        safe_addstr(stdscr, row, 2, "SUBTASKS:", curses.A_BOLD)
        row += 1
        for subtask in SUBTASKS[name][:max(1, height - row - 5)]:
            subtask_state = subtasks.get(subtask, {})
            active = subtask_sessions.get(f"{name}/{subtask}", {})
            status = active.get("status", subtask_state.get("status", "pending"))
            task = active.get("task", subtask_state.get("task", ""))
            safe_addstr(stdscr, row, 4,
                        f"{subtask:<18} {status:<9} {task}")
            row += 1
        row += 1

    workers = stage_worker_records(name)
    if workers:
        selected_index = worker_view_index.get(name, 0) % len(workers)
        worker_view_index[name] = selected_index
        running_count = sum(
            1 for worker in workers if worker.get("status") == "running")
        configured_tools = sorted({worker.get("tool", "") for worker in workers})
        limits = " ".join(
            f"{tool}={worker_limit(name, tool)}"
            for tool in configured_tools if tool
        )
        safe_addstr(
            stdscr, row, 2,
            f"WORKERS: {running_count} running / {len(workers)} shown "
            f"({limits})  <-/-> select worker",
            curses.A_BOLD,
        )
        row += 1
        visible_count = max(1, min(len(workers), height - row - 8))
        first = max(0, min(
            selected_index - visible_count // 2,
            len(workers) - visible_count,
        ))
        for index in range(first, first + visible_count):
            worker = workers[index]
            worker_id = worker.get("worker_id", 0)
            worker_id = int(worker_id) if str(worker_id).isdigit() else 0
            worker_label = (
                f"{worker.get('tool', '?')}[{worker_id:02d}] "
                f"{worker.get('status', 'unknown'):<8} "
                f"{worker.get('target', '')}"
            )
            safe_addstr(
                stdscr, row, 4, worker_label,
                curses.A_REVERSE if index == selected_index else 0,
            )
            row += 1
        selected_worker = workers[selected_index]
        safe_addstr(
            stdscr, row, 4,
            f"Selected: {selected_worker.get('tool', '?')} "
            f"[{selected_worker.get('worker_id', '?')}] "
            f"{selected_worker.get('task', '')} "
            f"(completed {selected_worker.get('completed', 0)})",
        )
        row += 1
        if selected_worker.get("command"):
            safe_addstr(
                stdscr, row, 4,
                "CMD: " + str(selected_worker["command"]),
            )
            row += 1
        if selected_worker.get("error"):
            safe_addstr(
                stdscr, row, 4,
                "ERROR: " + str(selected_worker["error"]),
                curses.color_pair(4),
            )
            row += 1
        row += 1

    terminal_rows = height - row - 2
    visible = lines[-max(1, terminal_rows):]
    for index, line in enumerate(visible):
        if row + index >= height - 2:
            break
        safe_addstr(stdscr, row + index, 2, line)
    safe_addstr(
        stdscr, height - 2, 2,
        "←/→: worker view | .workers <stage> <tool> <10|20|50> | r: results",
        curses.color_pair(7),
    )
    safe_addstr(stdscr, height - 1, 0,
                "> " + input_buf,
                curses.A_BOLD)
    stdscr.move(height - 1, min(len("> " + current_input_display()), width - 1))


def render_autonomous_view(stdscr, height: int, width: int) -> None:
    header_row = render_tab_bar(stdscr, 0, width)
    safe_addstr(stdscr, header_row, 2, "AUTONOMOUS", curses.color_pair(6) | curses.A_BOLD)
    safe_addstr(stdscr, header_row + 1, 2, "-" * min(width - 4, 62), curses.color_pair(6))

    row = header_row + 3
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

    safe_addstr(stdscr, height - 2, 2, "r: results", curses.color_pair(7))
    prompt = "> " + current_input_display()
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def render_results_view(stdscr, height: int, width: int, tab: int) -> None:
    header_row = render_tab_bar(stdscr, 0, width)
    if tab == 0:
        name = "dashboard"
    elif tab == len(STAGES) + 1:
        name = "autonomous"
    elif tab == len(STAGES) + 2:
        name = "panel"
    else:
        name = STAGES[tab - 1]["name"]
    levels = ("summary", "procedures", "executions", "exact commands")
    level_name = levels[min(results_view_level, len(levels) - 1)]
    safe_addstr(stdscr, header_row, 2, f"RESULTS: {name} / {level_name}",
                curses.color_pair(6) | curses.A_BOLD)
    safe_addstr(stdscr, header_row + 1, 2, "-" * min(width - 4, 80),
                curses.color_pair(6))
    page_size = max(1, height - header_row - 5)
    max_scroll = max(0, len(results_view_lines) - page_size)
    scroll = min(results_view_scroll, max_scroll)
    visible = results_view_lines[scroll:scroll + page_size]
    for index, line in enumerate(visible):
        safe_addstr(
            stdscr, header_row + 2 + index, 2,
            line[results_view_horizontal:results_view_horizontal + width - 4],
        )
    safe_addstr(stdscr, height - 2, 2,
                f"r: close | i: drill down | o: back/exit | "
                f"up/down: scroll | left/right: command "
                f"({scroll + 1}-{min(scroll + page_size, len(results_view_lines))}"
                f"/{len(results_view_lines)})",
                curses.color_pair(7))
    prompt = "> " + current_input_display()
    safe_addstr(stdscr, height - 1, 0, prompt, curses.A_BOLD)
    stdscr.move(height - 1, min(len(prompt), width - 1))


def run_tui(stdscr) -> None:
    global current_tab, input_buf, msg, msg_color, results_view, results_view_lines
    global results_view_levels, results_view_level, results_view_scroll
    global results_view_horizontal
    global panel_stage
    global panel_tool_offset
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
    max_tab = len(STAGES) + 2
    while True:
        now = time.time()
        if now - last_poll >= POLL_INTERVAL:
            update_statuses()
            last_poll = now

        key = stdscr.getch()
        if key != -1:
            waiting_input = waiting_session_for_tab(current_tab)
            if key == 9:
                current_tab = (current_tab + 1) % (max_tab + 1)
                input_buf = ""
                results_view = False
                results_view_lines = []
                results_view_levels = []
                results_view_level = results_view_scroll = 0
                results_view_horizontal = 0
                msg = ""
            elif key == curses.KEY_BTAB:
                current_tab = (current_tab - 1) % (max_tab + 1)
                input_buf = ""
                results_view = False
                results_view_lines = []
                results_view_levels = []
                results_view_level = results_view_scroll = 0
                results_view_horizontal = 0
                msg = ""
            elif (not input_buf and (results_view or not waiting_input)
                  and key in [ord(str(index)) for index in range(max_tab + 1)]):
                current_tab = key - ord("0")
                input_buf = ""
                results_view = False
                results_view_lines = []
                results_view_levels = []
                results_view_level = results_view_scroll = 0
                results_view_horizontal = 0
                msg = ""
            elif (not input_buf and key == ord("r")
                  and (results_view or not waiting_input)):
                result = handle_command("r")
                if result:
                    msg, msg_color = result
            elif results_view and not input_buf and key == ord("i"):
                if results_view_levels and results_view_level + 1 < len(results_view_levels):
                    results_view_level += 1
                    results_view_lines = results_view_levels[results_view_level]
                    results_view_scroll = 0
                    results_view_horizontal = 0
                else:
                    msg, msg_color = (
                        "Already at the most detailed results level",
                        curses.color_pair(5),
                    )
            elif results_view and not input_buf and key == ord("o"):
                if results_view_level > 0:
                    results_view_level -= 1
                    results_view_lines = results_view_levels[results_view_level]
                    results_view_scroll = 0
                    results_view_horizontal = 0
                else:
                    results_view = False
                    results_view_lines = []
                    results_view_levels = []
                    results_view_level = results_view_scroll = 0
                    results_view_horizontal = 0
            elif key == 27 and results_view:
                results_view = False
                results_view_lines = []
                results_view_levels = []
                results_view_level = results_view_scroll = 0
                results_view_horizontal = 0
            elif (key == ord("q") and not input_buf
                  and (results_view or not waiting_input)):
                if results_view:
                    results_view = False
                    results_view_lines = []
                    results_view_levels = []
                    results_view_level = results_view_scroll = 0
                    results_view_horizontal = 0
                elif current_tab != 0:
                    current_tab = 0
                    msg = ""
                else:
                    raise KeyboardInterrupt
            elif key in (curses.KEY_ENTER, 10, 13):
                entered = input_buf
                command = entered.strip()
                input_buf = ""
                orchestrator_command = command.startswith(".")
                if (waiting_input and not results_view
                        and not orchestrator_command):
                    try:
                        send_waiting_input(waiting_input[0], entered)
                        sensitive = re.search(
                            r"password|passphrase|api\s*key|token",
                            waiting_input[1], re.I)
                        msg = (
                            "Input sent to waiting stage"
                            if sensitive or not command else
                            f"Input sent to waiting stage: {command[:80]}"
                        )
                        msg_color = curses.color_pair(3)
                    except RuntimeError as error:
                        msg = f"Could not send stage input: {error}"
                        msg_color = curses.color_pair(4)
                elif command:
                    result = handle_command(
                        command[1:] if orchestrator_command else command)
                    if result:
                        msg, msg_color = result
                    update_statuses()
            elif results_view and key in (
                curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE
            ):
                page_size = max(1, stdscr.getmaxyx()[0] - 7)
                max_scroll = max(0, len(results_view_lines) - page_size)
                if key == curses.KEY_UP:
                    results_view_scroll = max(0, results_view_scroll - 1)
                elif key == curses.KEY_DOWN:
                    results_view_scroll = min(max_scroll, results_view_scroll + 1)
                elif key == curses.KEY_PPAGE:
                    results_view_scroll = max(0, results_view_scroll - page_size)
                else:
                    results_view_scroll = min(max_scroll, results_view_scroll + page_size)
            elif results_view and key in (curses.KEY_LEFT, curses.KEY_RIGHT):
                if key == curses.KEY_LEFT:
                    results_view_horizontal = max(0, results_view_horizontal - 20)
                else:
                    results_view_horizontal += 20
            elif (not results_view and not input_buf
                  and current_tab == len(STAGES) + 2
                  and panel_stage in WORKER_STAGES
                  and key in (curses.KEY_UP, curses.KEY_DOWN)):
                tools = SUBTASKS[panel_stage]
                if key == curses.KEY_UP:
                    panel_tool_offset = max(0, panel_tool_offset - 1)
                else:
                    panel_tool_offset = min(
                        max(0, len(tools) - 1), panel_tool_offset + 1)
            elif (not results_view and not input_buf
                  and current_tab == len(STAGES) + 2
                  and key in (curses.KEY_LEFT, curses.KEY_RIGHT)):
                stage_names = [stage["name"] for stage in STAGES]
                selected = stage_names.index(panel_stage)
                direction = -1 if key == curses.KEY_LEFT else 1
                panel_stage = stage_names[
                    (selected + direction) % len(stage_names)
                ]
                panel_tool_offset = 0
                msg = f"Panel stage: {panel_stage}"
                msg_color = curses.color_pair(3)
            elif (not results_view and not input_buf
                  and key in (curses.KEY_LEFT, curses.KEY_RIGHT)
                  and 1 <= current_tab <= len(STAGES)):
                stage_name = STAGES[current_tab - 1]["name"]
                workers = stage_worker_records(stage_name)
                if workers:
                    direction = -1 if key == curses.KEY_LEFT else 1
                    selected = (worker_view_index.get(stage_name, 0)
                                + direction) % len(workers)
                    worker_view_index[stage_name] = selected
                    worker = workers[selected]
                    msg = (
                        f"{stage_name}/{worker.get('tool')} worker "
                        f"{worker.get('worker_id')}: {worker.get('target', '')}"
                    )
                    msg_color = curses.color_pair(3)
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                input_buf = input_buf[:-1]
            elif 32 <= key < 127:
                input_buf += chr(key)

        stdscr.erase()
        height, width = stdscr.getmaxyx()
        if results_view:
            render_results_view(stdscr, height, width, current_tab)
        elif current_tab == 0:
            render_dashboard(stdscr, height, width)
        elif 1 <= current_tab <= len(STAGES):
            render_stage_view(stdscr, height, width, current_tab)
        elif current_tab == len(STAGES) + 1:
            render_autonomous_view(stdscr, height, width)
        elif current_tab == len(STAGES) + 2:
            render_panel_view(stdscr, height, width)
        stdscr.refresh()
        time.sleep(0.05)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SCOPERUNNER stage orchestrator")
    parser.add_argument("scope", nargs="?", default=str(ASSET_DIR),
                        help="Scope file or Radar asset inventory directory")
    parser.add_argument("mode", nargs="?", choices=("passive", "chaos"),
                        default="passive", help="Recon mode")
    parser.add_argument("--mode", dest="mode_option",
                        choices=("passive", "chaos"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--start", nargs="*", metavar="STAGE",
                        help="Start named stages immediately (all stages if omitted)")
    parser.add_argument("--no-prompt", action="store_true",
                        help="Start requested stages without prompts")
    parser.add_argument("--resume", action="store_true",
                        help="Confirm recovery of unfinished stages without prompting")
    return parser.parse_args()


def main() -> int:
    global scope_file, recon_mode, resume_mode, cleanup_done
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

    cleanup_done = False
    init_state()
    resume_requested = confirm_resume(args)
    if resume_requested is None:
        cleanup_done = True
        return 1
    resumed = restore_workflow(resume_requested)
    print(f"[*] Scope: {scope_file}")
    print(f"[*] Recon mode: {recon_mode}")

    requested = args.start
    if resumed:
        print("[*] Resuming unfinished stages from checkpoints")
        update_statuses()
    elif requested:
        unknown = [name for name in requested
                   if name not in stage_state]
        if unknown:
            print(f"[!] Unknown stage(s): {', '.join(unknown)}")
            return 1
        for name in requested:
            spawn_stage(name)
    else:
        for stage in STAGES:
            stage_state[stage["name"]]["status"] = "queued"
        update_statuses()
    save_workflow()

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
