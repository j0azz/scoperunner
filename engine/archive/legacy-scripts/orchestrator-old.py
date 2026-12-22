#!/usr/bin/env python3
"""
orchestrator.py — SCOPERUNNER: multi-tab TUI stage manager.

Each stage runs in its own tmux session (real bash, attachable).
Tab 0: Dashboard (status + commands)
Tab 1-5: Live terminal output of each stage

Keys:
    Tab / Shift+Tab   — cycle tabs
    0-5               — jump directly
    q                 — quit (dashboard) / back to dashboard (stage tab)
    Enter             — execute command (dashboard only)

Usage:
    python3 orchestrator.py ./scope/hackerone_assets.txt
"""

import atexit
import curses
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

# ─── Config ───────────────────────────────────────────────────────────────────

OUTPUT_DIR = Path("output")
STATUS_DIR = OUTPUT_DIR / ".status"
LOG_DIR = Path("logs")
FLAGS_FILE = OUTPUT_DIR / "lhfg" / "FLAGS.json"
TMUX_BASE = "scope"
POLL_INTERVAL = 1.0

STAGES = [
    {"name": "discovery",  "script": "discovery.py",   "desc": "Auto-retrieve scope (H1 API, etc.)",     "deps": [],              "gate": None},
    {"name": "recon",      "script": "recon.py",       "desc": "Passive/active recon",                    "deps": [],              "gate": None},
    {"name": "lhfg",       "script": "lhfg.py",        "desc": "Low hanging fruits (fast critical)",      "deps": ["recon"],      "gate": None},
    {"name": "vulnassess", "script": "vulnassess.py",  "desc": "Deep vuln assessment, priv esc, chaining","deps": ["lhfg"],       "gate": None},
    {"name": "report",     "script": "report.py",      "desc": "Aggregate findings into final report",    "deps": ["vulnassess"],"gate": "flags_non_empty"},
]

# ─── State ────────────────────────────────────────────────────────────────────

stage_state: dict[str, dict] = {}
scope_file: str = ""
current_tab: int = 0
input_buf: str = ""
msg: str = ""
msg_color: int = 0


# ─── Cleanup (single source of truth) ─────────────────────────────────────────

def _cleanup():
    subprocess.run(
        ["bash", "-c", f"tmux list-sessions -F '{{{{session_name}}}}' 2>/dev/null | grep ^{TMUX_BASE}_ | xargs -r -I{{}} tmux kill-session -t {{}}"],
        capture_output=True,
    )

atexit.register(_cleanup)


def init_state():
    global stage_state
    stage_state = {}
    for s in STAGES:
        stage_state[s["name"]] = {
            "status": "pending",
            "pid": None,
            "tmux_session": None,
            "current_task": "—",
            "started_at": None,
            "finished_at": None,
        }


# ─── Status file helpers ──────────────────────────────────────────────────────

def read_status(stage: str) -> str:
    f = STATUS_DIR / f"{stage}.status"
    if f.exists():
        return f.read_text().strip() or "—"
    return "—"


def write_status(stage: str, task: str):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / f"{stage}.status").write_text(task)


def write_pid(stage: str, pid: int):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / f"{stage}.pid").write_text(str(pid))


# ─── Process check ────────────────────────────────────────────────────────────

def is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def tmux_session_exists(session: str) -> bool:
    r = subprocess.run(["tmux", "has-session", "-t", session], capture_output=True)
    return r.returncode == 0


def tmux_session_active(session: str) -> bool:
    if not tmux_session_exists(session):
        return False
    r = subprocess.run(
        ["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        return False
    for line in r.stdout.strip().splitlines():
        try:
            if is_alive(int(line.strip())):
                return True
        except ValueError:
            continue
    return False


def capture_pane(session: str) -> list[str]:
    if not tmux_session_exists(session):
        return ["[session not found]"]
    r = subprocess.run(
        ["tmux", "capture-pane", "-t", session, "-p", "-S", "-50"],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        return ["[capture failed]"]
    lines = r.stdout.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    return lines if lines else ["(empty)"]


# ─── Stage lifecycle ──────────────────────────────────────────────────────────

def spawn_stage(name: str) -> bool:
    st = stage_state[name]
    stage_info = next(s for s in STAGES if s["name"] == name)

    if st["status"] == "running":
        return False

    for dep in stage_info["deps"]:
        if stage_state[dep]["status"] not in ("running", "done"):
            return False

    if stage_info["gate"] == "flags_non_empty" and not _has_findings():
        return False

    session = f"{TMUX_BASE}_{name}"

    # Kill stale session if it exists from a previous run
    if tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
        time.sleep(0.3)

    log_file = LOG_DIR / f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    script = stage_info["script"]
    cmd = f"python3 {script} {scope_file} 2>&1 | tee {log_file}"

    try:
        subprocess.run(
            ["tmux", "new-session", "-d", "-s", session, "-x", "200", "-y", "50", "bash"],
            check=True,
        )
        subprocess.run(
            ["tmux", "send-keys", "-t", session, cmd, "Enter"],
            check=True,
        )
    except subprocess.CalledProcessError:
        return False

    time.sleep(0.5)
    r = subprocess.run(
        ["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"],
        capture_output=True, text=True
    )
    pane_pid = None
    if r.returncode == 0 and r.stdout.strip():
        try:
            pane_pid = int(r.stdout.strip().splitlines()[0])
        except ValueError:
            pass

    st["status"] = "running"
    st["tmux_session"] = session
    st["pid"] = pane_pid
    st["started_at"] = datetime.now()
    st["current_task"] = f"starting {script}"
    write_pid(name, pane_pid or 0)
    write_status(name, f"starting {script}")
    return True


def kill_stage(name: str) -> bool:
    st = stage_state[name]
    if st["status"] != "running":
        return False

    session = st["tmux_session"]
    if session and tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)

    if st["pid"] and is_alive(st["pid"]):
        try:
            os.kill(st["pid"], signal.SIGTERM)
            time.sleep(1)
            if is_alive(st["pid"]):
                os.kill(st["pid"], signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass

    st["status"] = "killed"
    st["finished_at"] = datetime.now()
    st["current_task"] = "killed"
    write_status(name, "killed")
    return True


def update_statuses():
    global msg, msg_color

    for name, st in stage_state.items():
        if st["status"] == "running":
            session = st["tmux_session"]
            alive = tmux_session_active(session) if session else False
            if not alive:
                st["status"] = "done"
                st["finished_at"] = datetime.now()
                st["current_task"] = "finished"
                write_status(name, "finished")
                if session:
                    subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
            else:
                task = read_status(name)
                if task and task != "—":
                    st["current_task"] = task

    # Auto-start queued stages
    for s in STAGES:
        name = s["name"]
        st = stage_state[name]
        if st["status"] != "queued":
            continue
        dep_ok = all(stage_state[d]["status"] == "done" for d in s["deps"])
        if not dep_ok:
            continue
        if s["gate"] == "flags_non_empty" and not _has_findings():
            continue
        if spawn_stage(name):
            msg = f"[auto] {name} started (deps met)"
            msg_color = curses.color_pair(2)


def _has_findings() -> bool:
    if not FLAGS_FILE.exists():
        return False
    try:
        return len(json.loads(FLAGS_FILE.read_text())) > 0
    except (json.JSONDecodeError, FileNotFoundError):
        return False


# ─── Commands ─────────────────────────────────────────────────────────────────

def handle_command(cmd: str) -> tuple[str, int] | None:
    global current_tab
    parts = cmd.split()
    if not parts:
        return None

    cmd_name = parts[0].lower()

    if cmd_name in ("quit", "exit", "q"):
        raise KeyboardInterrupt

    elif cmd_name == "start":
        targets = parts[1:] if len(parts) > 1 else [s["name"] for s in STAGES]
        for name in targets:
            if name not in stage_state:
                return (f"Unknown stage: {name}", curses.color_pair(4))
            st = stage_state[name]
            if st["status"] == "running":
                return (f"{name} already running", curses.color_pair(4))
            info = next(s for s in STAGES if s["name"] == name)
            for dep in info["deps"]:
                if stage_state[dep]["status"] not in ("running", "done"):
                    return (f"{name} requires '{dep}' (running or done)", curses.color_pair(4))
            if info["gate"] == "flags_non_empty" and not _has_findings():
                stage_state[name]["status"] = "queued"
                return (f"{name} queued (waiting for findings)", curses.color_pair(5))
            if spawn_stage(name):
                idx = next(i for i, s in enumerate(STAGES) if s["name"] == name) + 1
                return (f"{name} started - press {idx} to view", curses.color_pair(2))
            else:
                return (f"{name} failed to start", curses.color_pair(4))

    elif cmd_name == "kill":
        if len(parts) < 2:
            return ("Usage: kill <stage>", curses.color_pair(5))
        for name in parts[1:]:
            if kill_stage(name):
                return (f"{name} killed", curses.color_pair(4))
            else:
                return (f"{name} not running", curses.color_pair(4))

    elif cmd_name == "attach":
        if len(parts) < 2:
            return ("Usage: attach <stage>", curses.color_pair(5))
        name = parts[1]
        st = stage_state.get(name, {})
        session = st.get("tmux_session")
        if not session or not tmux_session_exists(session):
            return (f"No active session for {name}", curses.color_pair(4))
        curses.nocbreak()
        curses.echo()
        curses.curs_set(1)
        subprocess.run(["tmux", "attach", "-t", session])
        curses.nodelay(True)
        curses.noecho()
        curses.curs_set(0)
        return (f"Detached from {name}", curses.color_pair(3))

    elif cmd_name == "view":
        if len(parts) < 2:
            return ("Usage: view <stage>", curses.color_pair(5))
        name = parts[1]
        for i, s in enumerate(STAGES):
            if s["name"] == name:
                current_tab = i + 1
                return (f"Viewing {name} (tab {i+1})", curses.color_pair(3))
        return (f"Unknown: {name}", curses.color_pair(4))

    elif cmd_name == "logs":
        if len(parts) < 2:
            return ("Usage: logs <stage> [n]", curses.color_pair(5))
        name = parts[1]
        n = int(parts[2]) if len(parts) > 2 else 10
        log_files = sorted(LOG_DIR.glob(f"{name}_*.log"))
        if not log_files:
            return (f"No logs for {name}", curses.color_pair(5))
        lines = log_files[-1].read_text().strip().splitlines()[-n:]
        return (f"{name}: {lines[-1][:60] if lines else '(empty)'}", curses.color_pair(7))

    elif cmd_name == "flags":
        if not FLAGS_FILE.exists():
            return ("No findings yet", curses.color_pair(5))
        try:
            flags = json.loads(FLAGS_FILE.read_text())
            n = len(flags)
            crit = sum(1 for f in flags if f.get("severity") == "critical")
            return (f"{n} findings ({crit} critical)", curses.color_pair(5))
        except json.JSONDecodeError:
            return ("FLAGS.json parse error", curses.color_pair(4))

    elif cmd_name == "open":
        if len(parts) < 2:
            return ("Usage: open <path>", curses.color_pair(5))
        path = Path(parts[1])
        if not path.is_absolute():
            path = OUTPUT_DIR / path
        if not path.exists():
            return (f"{path} not found", curses.color_pair(4))
        editor = os.environ.get("EDITOR", "less")
        curses.nocbreak()
        curses.echo()
        curses.curs_set(1)
        subprocess.run([editor, str(path)])
        curses.nodelay(True)
        curses.noecho()
        curses.curs_set(0)
        return None

    elif cmd_name in ("help", "?"):
        return ("Tab/1-5:switch | start [s] | kill <s> | attach <s> | view <s> | flags | open <p> | quit", curses.color_pair(7))

    else:
        return (f"Unknown: {cmd_name}. Type 'help'", curses.color_pair(4))


# ─── Renderers ────────────────────────────────────────────────────────────────

def render_dashboard(stdscr, h, w):
    global input_buf, msg, msg_color

    title = "  S C O P E R U N N E R"
    stdscr.addstr(0, max(0, (w - len(title)) // 2), title, curses.color_pair(6) | curses.A_BOLD)
    stdscr.addstr(1, 0, "  " + "=" * min(w - 2, 62), curses.color_pair(6))

    # Tab bar
    tab_labels = ["0:dashboard"] + [f"{i}:{s['name'][:8]}" for i, s in enumerate(STAGES, 1)]
    col = 2
    for i, label in enumerate(tab_labels):
        if col + len(label) > w - 1:
            break
        if i == current_tab:
            stdscr.addstr(2, col, label, curses.color_pair(6) | curses.A_REVERSE)
        else:
            stdscr.addstr(2, col, label, curses.color_pair(7))
        col += len(label) + 3

    # Header
    stdscr.addstr(4, 2, f"{'STAGE':<18} {'STATUS':<12} {'CURRENT TASK'}", curses.A_BOLD)
    stdscr.addstr(5, 2, "-" * min(w - 4, 62))

    status_icons = {"pending": "o", "running": "*", "done": "v", "failed": "x", "killed": "x", "queued": "~"}
    status_colors = {
        "pending": curses.color_pair(5),
        "running": curses.color_pair(2) | curses.A_BOLD,
        "done": curses.color_pair(3),
        "failed": curses.color_pair(4),
        "killed": curses.color_pair(4),
        "queued": curses.color_pair(5),
    }

    for i, s in enumerate(STAGES):
        name = s["name"]
        st = stage_state[name]
        status = st["status"]
        task = st["current_task"][:max(0, w - 40)]
        icon = status_icons.get(status, "?")
        color = status_colors.get(status, curses.color_pair(1))
        row = 6 + i
        if row >= h - 5:
            break
        stdscr.addstr(row, 2, name.ljust(18))
        stdscr.addstr(row, 20, f"{icon} {status:<10}", color)
        stdscr.addstr(row, 33, task[:w - 35])

    sep_row = 6 + len(STAGES)
    if sep_row < h - 5:
        stdscr.addstr(sep_row, 2, "-" * min(w - 4, 62))

    flag_row = sep_row + 1
    if flag_row < h - 5:
        if FLAGS_FILE.exists():
            try:
                flags = json.loads(FLAGS_FILE.read_text())
                n = len(flags)
                crit = sum(1 for f in flags if f.get("severity") == "critical")
                high = sum(1 for f in flags if f.get("severity") == "high")
                stdscr.addstr(flag_row, 2, f"FLAGS: {n} finding(s) - {crit} critical, {high} high", curses.color_pair(5))
            except (json.JSONDecodeError, FileNotFoundError):
                stdscr.addstr(flag_row, 2, "FLAGS: (parse error)", curses.color_pair(4))
        else:
            stdscr.addstr(flag_row, 2, "FLAGS: none yet", curses.color_pair(7))

    if msg:
        msg_row = flag_row + 1 if flag_row < h - 4 else h - 3
        if msg_row < h - 1:
            stdscr.addstr(msg_row, 2, msg[:w - 3], msg_color)

    prompt = "> " + input_buf
    stdscr.addstr(h - 1, 0, prompt[:w - 1], curses.A_BOLD)
    stdscr.move(h - 1, min(len(prompt), w - 1))


def render_stage_view(stdscr, h, w, tab_index: int):
    stage_info = STAGES[tab_index - 1]
    name = stage_info["name"]
    st = stage_state[name]
    session = st["tmux_session"]

    # Tab bar
    tab_labels = ["0:dashboard"] + [f"{i}:{s['name'][:8]}" for i, s in enumerate(STAGES, 1)]
    col = 2
    for i, label in enumerate(tab_labels):
        if col + len(label) > w - 1:
            break
        if i == current_tab:
            stdscr.addstr(0, col, label, curses.color_pair(6) | curses.A_REVERSE)
        else:
            stdscr.addstr(0, col, label, curses.color_pair(7))
        col += len(label) + 3

    status = st["status"]
    color = {
        "running": curses.color_pair(2) | curses.A_BOLD,
        "done": curses.color_pair(3),
        "pending": curses.color_pair(5),
        "killed": curses.color_pair(4),
        "failed": curses.color_pair(4),
        "queued": curses.color_pair(5),
    }.get(status, curses.color_pair(1))

    header = f"  {name}  [{status}]  {st['current_task'][:max(0, w-30)]}"
    stdscr.addstr(1, 0, header[:w - 1], color)
    stdscr.addstr(2, 0, "  " + "-" * min(w - 2, 80), curses.color_pair(6))

    if session and tmux_session_exists(session):
        lines = capture_pane(session)
    else:
        lines = [f"[{name} not running - no terminal to capture]"]

    max_lines = h - 4
    visible = lines[-max_lines:] if len(lines) > max_lines else lines
    for i, line in enumerate(visible):
        row = 3 + i
        if row >= h - 1:
            break
        stdscr.addstr(row, 2, line[:w - 3])

    stdscr.addstr(h - 1, 0, "  [Tab] next | [Shift+Tab] prev | [0-5] jump | [q] back", curses.color_pair(7))


# ─── TUI main loop ────────────────────────────────────────────────────────────

def run_tui(stdscr):
    global current_tab, input_buf, msg, msg_color

    curses.curs_set(0)
    curses.noecho()
    curses.cbreak()
    stdscr.nodelay(True)
    stdscr.keypad(True)

    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_WHITE, -1)
    curses.init_pair(2, curses.COLOR_GREEN, -1)
    curses.init_pair(3, curses.COLOR_CYAN, -1)
    curses.init_pair(4, curses.COLOR_RED, -1)
    curses.init_pair(5, curses.COLOR_YELLOW, -1)
    curses.init_pair(6, curses.COLOR_MAGENTA, -1)
    curses.init_pair(7, curses.COLOR_BLUE, -1)

    last_poll = 0.0
    max_tab = len(STAGES)

    while True:
        now = time.time()
        if now - last_poll >= POLL_INTERVAL:
            update_statuses()
            last_poll = now

        ch = stdscr.getch()
        if ch != -1:
            if ch == 9:  # Tab
                current_tab = (current_tab + 1) % (max_tab + 1)
                msg = ""
            elif ch == curses.KEY_BTAB:  # Shift+Tab
                current_tab = (current_tab - 1) % (max_tab + 1)
                msg = ""
            elif ch in (ord('0'), ord('1'), ord('2'), ord('3'), ord('4'), ord('5')):
                current_tab = ch - ord('0')
                msg = ""
            elif ch == ord('q'):
                if current_tab != 0:
                    current_tab = 0
                    msg = ""
                else:
                    raise KeyboardInterrupt

            if current_tab == 0:
                if ch in (curses.KEY_ENTER, 10, 13):
                    cmd = input_buf.strip()
                    input_buf = ""
                    if cmd:
                        result = handle_command(cmd)
                        if result:
                            msg, msg_color = result
                        update_statuses()
                elif ch == curses.KEY_BACKSPACE or ch == 127 or ch == 8:
                    if input_buf:
                        input_buf = input_buf[:-1]
                elif 32 <= ch < 127:
                    input_buf += chr(ch)

        stdscr.erase()
        h, w = stdscr.getmaxyx()

        if current_tab == 0:
            render_dashboard(stdscr, h, w)
        else:
            render_stage_view(stdscr, h, w, current_tab)

        stdscr.refresh()
        time.sleep(0.05)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    global scope_file

    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <targets_csv>")
        sys.exit(1)

    scope_file = sys.argv[1]
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    if shutil.which("tmux") is None:
        print("[!] tmux not found. Run inside WSL: wsl -d kali-linux")
        sys.exit(1)

    # Kill leftover sessions from previous runs (unconditional)
    leftover = subprocess.run(
        ["bash", "-c", f"tmux list-sessions -F '{{{{session_name}}}}' 2>/dev/null | grep ^{TMUX_BASE}_"],
        capture_output=True, text=True
    ).stdout.strip().splitlines()

    if leftover:
        print(f"[!] Killing {len(leftover)} leftover session(s): {', '.join(leftover)}")
        for sess in leftover:
            subprocess.run(["tmux", "kill-session", "-t", sess], capture_output=True)
        print("    [v] Cleaned up")

    init_state()

    print(f"[*] Scope:  {scope_file}")
    print(f"[*] Stages: {', '.join(s['name'] for s in STAGES)}")
    print()

    for s in STAGES:
        name = s["name"]
        answer = input(f"  Start {name} ({s['desc']})? [y/N]: ").strip().lower()
        if answer in ("y", "yes"):
            dep_ok = all(stage_state[d]["status"] in ("running", "done") for d in s["deps"])
            if not dep_ok:
                pending = [d for d in s["deps"] if stage_state[d]["status"] not in ("running", "done")]
                print(f"    [!] Skipped - requires: {', '.join(pending)}")
                continue
            if s["gate"] == "flags_non_empty" and not _has_findings():
                print(f"    [!] Queued - will auto-start when findings exist")
                stage_state[name]["status"] = "queued"
                continue
            if spawn_stage(name):
                print(f"    [v] {name} started")
            else:
                print(f"    [x] {name} failed")

    print("\n[*] TUI starting. Keys:")
    print("    Tab / Shift+Tab  - switch views")
    print("    0-5              - jump to tab")
    print("    q                - quit (dashboard) / back (stage)")
    print("    Enter            - execute command (dashboard)")
    print()

    try:
        curses.wrapper(run_tui)
    except KeyboardInterrupt:
        pass

    print("\n[*] All stages stopped. Bye.")


if __name__ == "__main__":
    main()   