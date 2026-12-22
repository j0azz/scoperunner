#!/usr/bin/env python3
"""SCOPERUNNER — multi-tab TUI stage manager with autonomous agent."""
import atexit, curses, json, os, shutil, signal, subprocess, sys, time
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path("output")
STATUS_DIR = OUTPUT_DIR / ".status"
LOG_DIR = Path("logs")
FLAGS_FILE = OUTPUT_DIR / "lhfg" / "FLAGS.json"
TMUX_BASE = "scope"
POLL_INTERVAL = 0.8
APPROVALS_FILE = STATUS_DIR / "approvals.json"
INSIGHTS_FILE = STATUS_DIR / "insights.json"
AGENT_STATE_FILE = STATUS_DIR / "agent_state.json"
DEFAULT_RECON_MODE = "passive"

STAGES = [
    {"name": "discovery",  "script": "discovery.py",   "desc": "Auto-retrieve scope",           "deps": [],              "gate": None},
    {"name": "recon",      "script": "recon.py",       "desc": "Passive/active recon",          "deps": [],              "gate": None},
    {"name": "lhfg",       "script": "lhfg.py",        "desc": "Low hanging fruits",            "deps": ["recon"],      "gate": None},
    {"name": "vulnassess", "script": "vulnassess.py",  "desc": "Deep vuln assessment",          "deps": ["lhfg"],       "gate": None},
    {"name": "report",     "script": "report.py",      "desc": "Aggregate findings",            "deps": ["vulnassess"], "gate": "flags_non_empty"},
]

stage_state = {}
scope_file = ""
current_tab = 0
input_buf = ""
msg = ""
msg_color = 0
recon_mode = DEFAULT_RECON_MODE


def _cleanup():
    subprocess.run("bash -c 'tmux list-sessions -F \"{{session_name}}\" 2>/dev/null | grep ^scope_ | xargs -r -I{} tmux kill-session -t {}'", shell=True, capture_output=True)
atexit.register(_cleanup)


def load_approvals():
    if APPROVALS_FILE.exists():
        try: return json.loads(APPROVALS_FILE.read_text())
        except: pass
    return []

def save_approvals(a):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    APPROVALS_FILE.write_text(json.dumps(a, indent=2))

def pending_approvals(): return [a for a in load_approvals() if a.get("status") == "pending"]

def load_insights():
    if INSIGHTS_FILE.exists():
        try: return json.loads(INSIGHTS_FILE.read_text())
        except: pass
    return []

def save_insights(i):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    INSIGHTS_FILE.write_text(json.dumps(i[-200:], indent=2))

def add_approval(task_id, tool_name, target, command_preview):
    a = load_approvals()
    e = {"id": task_id, "tool": tool_name, "target": target, "command": command_preview, "status": "pending", "created_at": datetime.now().isoformat(), "decision": None, "decided_at": None}
    a.append(e); save_approvals(a); return e

def approve_approval(task_id, by="user"):
    a = load_approvals()
    for x in a:
        if x["id"] == task_id and x["status"] == "pending":
            x.update({"status": "approved", "decision": "approved", "decided_at": datetime.now().isoformat(), "approved_by": by})
            save_approvals(a); return True
    return False

def reject_approval(task_id, by="user"):
    a = load_approvals()
    for x in a:
        if x["id"] == task_id and x["status"] == "pending":
            x.update({"status": "rejected", "decision": "rejected", "decided_at": datetime.now().isoformat(), "rejected_by": by})
            save_approvals(a); return True
    return False

def add_insight(insight_type, message, source_tool="", source_target=""):
    i = load_insights()
    i.append({"type": insight_type, "message": message, "source_tool": source_tool, "source_target": source_target, "timestamp": datetime.now().isoformat()})
    save_insights(i)

def clear_insights(): save_insights([])
def clear_approvals(): save_approvals([])

def save_agent_state(s):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    AGENT_STATE_FILE.write_text(json.dumps(s, indent=2))

def load_agent_state():
    if AGENT_STATE_FILE.exists():
        try: return json.loads(AGENT_STATE_FILE.read_text())
        except: pass
    return {"decision_log": [], "total_approvals": 0, "total_rejections": 0}

def log_decision(action, task_id, tool, target, detail=""):
    s = load_agent_state()
    s["decision_log"].append({"time": datetime.now().isoformat(), "action": action, "task_id": task_id, "tool": tool, "target": target, "detail": detail})
    s["decision_log"] = s["decision_log"][-500:]
    if action == "approved": s["total_approvals"] = s.get("total_approvals", 0) + 1
    elif action == "rejected": s["total_rejections"] = s.get("total_rejections", 0) + 1
    save_agent_state(s)

def init_state():
    global stage_state
    stage_state = {s["name"]: {"status": "pending", "pid": None, "tmux_session": None, "current_task": "—", "started_at": None, "finished_at": None} for s in STAGES}

def read_status(stage):
    f = STATUS_DIR / f"{stage}.status"
    return f.read_text().strip() or "—" if f.exists() else "—"

def write_status(stage, task):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / f"{stage}.status").write_text(task)

def write_pid(stage, pid):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / f"{stage}.pid").write_text(str(pid))

def is_alive(pid):
    try: os.kill(pid, 0); return True
    except: return False

def tmux_session_exists(s): return subprocess.run(["tmux", "has-session", "-t", s], capture_output=True).returncode == 0

def tmux_session_active(session):
    if not tmux_session_exists(session): return False
    r = subprocess.run(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"], capture_output=True, text=True)
    if r.returncode != 0: return False
    for line in r.stdout.strip().splitlines():
        try:
            if is_alive(int(line.strip())): return True
        except: continue
    return False

def capture_pane(session):
    if not tmux_session_exists(session): return ["[session not found]"]
    r = subprocess.run(["tmux", "capture-pane", "-t", session, "-p", "-S", "-50"], capture_output=True, text=True)
    if r.returncode != 0: return ["[capture failed]"]
    lines = r.stdout.splitlines()
    while lines and not lines[-1].strip(): lines.pop()
    return lines if lines else ["(empty)"]

def _has_findings():
    if not FLAGS_FILE.exists(): return False
    try: return len(json.loads(FLAGS_FILE.read_text())) > 0
    except: return False

def spawn_stage(name):
    st = stage_state[name]
    si = next(s for s in STAGES if s["name"] == name)
    if st["status"] == "running": return False
    for dep in si["deps"]:
        if stage_state[dep]["status"] not in ("running", "done"): return False
    if si["gate"] == "flags_non_empty" and not _has_findings(): return False
    session = f"{TMUX_BASE}_{name}"
    if tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
        time.sleep(0.3)
    log_file = LOG_DIR / f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    script = si["script"]
    cmd = f"python3 {script} {scope_file} {recon_mode} 2>&1 | tee {log_file}" if name == "recon" else f"python3 {script} {scope_file} 2>&1 | tee {log_file}"
    try:
        subprocess.run(["tmux", "new-session", "-d", "-s", session, "-x", "200", "-y", "50", "bash"], check=True)
        subprocess.run(["tmux", "send-keys", "-t", session, cmd, "Enter"], check=True)
    except: return False
    time.sleep(0.5)
    r = subprocess.run(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"], capture_output=True, text=True)
    pane_pid = None
    if r.returncode == 0 and r.stdout.strip():
        try: pane_pid = int(r.stdout.strip().splitlines()[0])
        except: pass
    st.update({"status": "running", "tmux_session": session, "pid": pane_pid, "started_at": datetime.now(), "current_task": f"starting {script}"})
    write_pid(name, pane_pid or 0)
    write_status(name, f"starting {script}")
    return True

def kill_stage(name):
    st = stage_state[name]
    if st["status"] not in ("running", "queued"): return False
    session = st["tmux_session"]
    if session and tmux_session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
    if st["pid"] and is_alive(st["pid"]):
        try:
            os.kill(st["pid"], signal.SIGTERM)
            time.sleep(1)
            if is_alive(st["pid"]): os.kill(st["pid"], signal.SIGKILL)
        except: pass
    st.update({"status": "killed", "finished_at": datetime.now(), "current_task": "killed"})
    write_status(name, "killed")
    return True

def update_statuses():
    global msg, msg_color
    for name, st in stage_state.items():
        if st["status"] == "running":
            session = st["tmux_session"]
            alive = tmux_session_active(session) if session else False
            if not alive:
                st.update({"status": "done", "finished_at": datetime.now(), "current_task": "finished"})
                write_status(name, "finished")
                if session: subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
            else:
                task = read_status(name)
                if task and task != "—": st["current_task"] = task
    for s in STAGES:
        name = s["name"]; st = stage_state[name]
        if st["status"] != "queued": continue
        if not all(stage_state[d]["status"] == "done" for d in s["deps"]): continue
        if s["gate"] == "flags_non_empty" and not _has_findings(): continue
        if spawn_stage(name):
            msg = f"[auto] {name} started (deps met)"
            msg_color = curses.color_pair(2)

def _signal(tid, val):
    d = STATUS_DIR / "approvals"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{tid}.decision").write_text(val)


def handle_command(cmd):
    global current_tab
    parts = cmd.split()
    if not parts: return None
    cn = parts[0].lower()
    if cn in ("quit", "exit", "q"): raise KeyboardInterrupt
    elif cn == "start":
        targets = parts[1:] if len(parts) > 1 else [s["name"] for s in STAGES]
        for name in targets:
            if name not in stage_state: return (f"Unknown stage: {name}", curses.color_pair(4))
            st = stage_state[name]
            if st["status"] == "running": return (f"{name} already running", curses.color_pair(4))
            if st["status"] in ("done", "killed"): return (f"{name} already finished", curses.color_pair(4))
            info = next(s for s in STAGES if s["name"] == name)
            for dep in info["deps"]:
                if stage_state[dep]["status"] not in ("running", "done"): return (f"{name} requires '{dep}'", curses.color_pair(4))
            if info["gate"] == "flags_non_empty" and not _has_findings():
                stage_state[name]["status"] = "queued"
                return (f"{name} queued (waiting for findings)", curses.color_pair(5))
            if spawn_stage(name):
                idx = next(i for i, s in enumerate(STAGES) if s["name"] == name) + 1
                return (f"{name} started - press {idx} to view", curses.color_pair(2))
            else: return (f"{name} failed to start", curses.color_pair(4))
    elif cn in ("stop", "kill"):
        if len(parts) < 2: return ("Usage: stop <stage>", curses.color_pair(5))
        for name in parts[1:]:
            if name not in stage_state: return (f"Unknown stage: {name}", curses.color_pair(4))
            if kill_stage(name): return (f"{name} stopped", curses.color_pair(4))
            else: return (f"{name} not running", curses.color_pair(4))
    elif cn in ("show", "view"):
        if len(parts) < 2: return ("Usage: show <stage>", curses.color_pair(5))
        name = parts[1]
        if name not in stage_state: return (f"Unknown stage: {name}", curses.color_pair(4))
        st = stage_state[name]
        info = next(s for s in STAGES if s["name"] == name)
        detail = (f"{name} [{st['status']}] {st['current_task']}\n"
                  f"  Started: {st['started_at'] or '—'}\n"
                  f"  Finished: {st['finished_at'] or '—'}\n"
                  f"  Deps: {', '.join(info['deps']) if info['deps'] else 'none'}\n"
                  f"  Gate: {info['gate'] or 'none'}")
        # Switch to that stage's tab
        idx = next(i for i, s in enumerate(STAGES) if s["name"] == name) + 1
        current_tab = idx
        return (detail, curses.color_pair(3))
    elif cn == "attach":
        if len(parts) < 2: return ("Usage: attach <stage>", curses.color_pair(5))
        name = parts[1]; st = stage_state.get(name, {}); sess = st.get("tmux_session")
        if not sess or not tmux_session_exists(sess): return (f"No active session for {name}", curses.color_pair(4))
        curses.nocbreak(); curses.echo(); curses.curs_set(1)
        subprocess.run(["tmux", "attach", "-t", sess])
        curses.nodelay(True); curses.noecho(); curses.curs_set(0)
        return (f"Detached from {name}", curses.color_pair(3))
    elif cn == "logs":
        if len(parts) < 2: return ("Usage: logs <stage> [n]", curses.color_pair(5))
        name = parts[1]; n = int(parts[2]) if len(parts) > 2 else 10
        lf = sorted(LOG_DIR.glob(f"{name}_*.log"))
        if not lf: return (f"No logs for {name}", curses.color_pair(5))
        lines = lf[-1].read_text().strip().splitlines()[-n:]
        return (f"{name}: {lines[-1][:60] if lines else '(empty)'}", curses.color_pair(7))
    elif cn == "flags":
        if not FLAGS_FILE.exists(): return ("No findings yet", curses.color_pair(5))
        try:
            flags = json.loads(FLAGS_FILE.read_text()); n = len(flags)
            crit = sum(1 for f in flags if f.get("severity") == "critical")
            high = sum(1 for f in flags if f.get("severity") == "high")
            return (f"{n} findings ({crit} critical, {high} high)", curses.color_pair(5))
        except: return ("FLAGS.json parse error", curses.color_pair(4))
    elif cn == "approve":
        if len(parts) < 2: return ("Usage: approve <id>", curses.color_pair(5))
        tid = parts[1]
        if approve_approval(tid):
            ap = load_approvals(); entry = next((a for a in ap if a["id"] == tid), None)
            if entry:
                log_decision("approved", tid, entry["tool"], entry["target"], "approved via TUI")
                _signal(tid, "approved")
                return (f"[✓] {tid} approved", curses.color_pair(2))
            return (f"Approval not found: {tid}", curses.color_pair(4))
        return (f"Approval not found or already decided", curses.color_pair(4))
    elif cn == "reject":
        if len(parts) < 2: return ("Usage: reject <id>", curses.color_pair(5))
        tid = parts[1]
        if reject_approval(tid):
            ap = load_approvals(); entry = next((a for a in ap if a["id"] == tid), None)
            if entry:
                log_decision("rejected", tid, entry["tool"], entry["target"], "rejected via TUI")
                _signal(tid, "rejected")
                return (f"[✗] {tid} rejected", curses.color_pair(4))
            return (f"Approval not found or already decided", curses.color_pair(4))
        return (f"Approval not found or already decided", curses.color_pair(4))
    elif cn == "approve-all":
        pending = [a for a in load_approvals() if a["status"] == "pending"]
        if not pending: return ("No pending approvals", curses.color_pair(7))
        for a in pending:
            approve_approval(a["id"]); log_decision("approved", a["id"], a["tool"], a["target"], "approve-all"); _signal(a["id"], "approved")
        return (f"[✓] All {len(pending)} approvals granted", curses.color_pair(2))
    elif cn == "reject-all":
        pending = [a for a in load_approvals() if a["status"] == "pending"]
        if not pending: return ("No pending approvals", curses.color_pair(7))
        for a in pending:
            reject_approval(a["id"]); log_decision("rejected", a["id"], a["tool"], a["target"], "reject-all"); _signal(a["id"], "rejected")
        return (f"[✗] All {len(pending)} approvals rejected", curses.color_pair(4))
    elif cn == "insights":
        ins = load_insights()
        if not ins: return ("No insights yet", curses.color_pair(7))
        icons = {"info": "📊", "warning": "⚠️", "critical": "🚨", "success": "✅"}
        lines = [f"{icons.get(i.get('type',''),'•')} {i.get('message','')}" for i in ins[-10:]]
        return ("\n".join(lines), curses.color_pair(7))
    elif cn == "clear":
        if len(parts) >= 2 and parts[1].lower() == "insights":
            clear_insights(); return ("[✓] Insights cleared", curses.color_pair(3))
        elif len(parts) >= 2 and parts[1].lower() == "approvals":
            pending = [a for a in load_approvals() if a["status"] == "pending"]
            for a in pending: reject_approval(a["id"])
            return (f"[✓] {len(pending)} pending approvals rejected and cleared", curses.color_pair(3))
        else: return ("Usage: clear insights | clear approvals", curses.color_pair(5))
    elif cn == "mode":
        if len(parts) < 2: return ("Usage: mode [passive|chaos]", curses.color_pair(5))
        mv = parts[1].lower()
        if mv not in ("passive", "chaos"): return ("Usage: mode [passive|chaos]", curses.color_pair(4))
        global recon_mode; recon_mode = mv
        return (f"[✓] Recon mode set to: {mv}", curses.color_pair(2))
    elif cn in ("help", "?"):
        return ("Tab/0-6:switch | start [s] | stop <s> | show <s> | attach <s> | flags | approve <id> | reject <id> | approve-all | reject-all | insights | clear insights|clear approvals | mode [p|c] | quit", curses.color_pair(7))
    return (f"Unknown: {cn}. Type 'help'", curses.color_pair(4))


def _tab_labels():
    return ["0:dashboard"] + [f"{i}:{s['name'][:8]}" for i, s in enumerate(STAGES, 1)] + ["6:agent"]

def _render_tab_bar(stdscr, row, w):
    tl = _tab_labels(); col = 2
    for i, label in enumerate(tl):
        if col + len(label) > w - 1: break
        stdscr.addstr(row, col, label, curses.color_pair(6) | curses.A_REVERSE if i == current_tab else curses.color_pair(7))
        col += len(label) + 3


def render_dashboard(stdscr, h, w):
    global input_buf, msg, msg_color
    title = "  S C O P E R U N N E R"
    stdscr.addstr(0, max(0, (w - len(title)) // 2), title, curses.color_pair(6) | curses.A_BOLD)
    stdscr.addstr(1, 0, "  " + "=" * min(w - 2, 62), curses.color_pair(6))
    _render_tab_bar(stdscr, 2, w)
    ml = f"  Mode: {recon_mode.upper()}"
    mc = curses.color_pair(5) if recon_mode == "chaos" else curses.color_pair(3)
    stdscr.addstr(2, max(0, w - len(ml) - 2), ml, mc | curses.A_BOLD)
    pend = pending_approvals()
    if pend:
        badge = f" ⏳ {len(pend)} pending"
        stdscr.addstr(2, max(0, w - len(badge) - 20), badge, curses.color_pair(4) | curses.A_BOLD)
    stdscr.addstr(4, 2, f"{'STAGE':<14} {'STATUS':<14} {'DEPENDENCIES':<20} {'CURRENT TASK'}", curses.A_BOLD)
    stdscr.addstr(5, 2, "-" * min(w - 4, 62))
    status_icons = {"pending": "○", "running": "●", "done": "✔", "failed": "✘", "killed": "✘", "queued": "◌"}
    status_colors = {"pending": curses.color_pair(5), "running": curses.color_pair(2) | curses.A_BOLD, "done": curses.color_pair(3), "failed": curses.color_pair(4), "killed": curses.color_pair(4), "queued": curses.color_pair(7)}
    # FIX: Always draw all stages, use relative rows within available space
    table_start = 6
    table_end = table_start + len(STAGES)
    # Ensure we have enough room
    min_required = table_end + 5  # table + flags + agent + prompt
    if h < min_required:
        # Compress: show only stage rows, skip extras
        pass
    for i, s in enumerate(STAGES):
        name = s["name"]; st = stage_state[name]; status = st["status"]
        deps = s["deps"]
        dep_text = ", ".join(f"{d}✓" if stage_state[d]["status"] == "done" else f"{d}✗" for d in deps) if deps else "—"
        task = st["current_task"][:max(0, w - 52)]
        icon = status_icons.get(status, "?")
        color = status_colors.get(status, curses.color_pair(1))
        row = table_start + i
        stdscr.addstr(row, 2, name.ljust(14))
        stdscr.addstr(row, 16, f"{icon} {status:<12}", color)
        stdscr.addstr(row, 30, dep_text[:18])
        stdscr.addstr(row, 50, task[:w - 52])
    # Flags info
    flag_row = table_end
    if flag_row < h - 4:
        stdscr.addstr(flag_row, 2, "-" * min(w - 4, 62))
        flag_row += 1
    if flag_row < h - 4:
        if FLAGS_FILE.exists():
            try:
                flags = json.loads(FLAGS_FILE.read_text()); n = len(flags)
                crit = sum(1 for f in flags if f.get("severity") == "critical")
                high = sum(1 for f in flags if f.get("severity") == "high")
                stdscr.addstr(flag_row, 2, f"FLAGS: {n} finding(s) - {crit} critical, {high} high", curses.color_pair(5))
            except: stdscr.addstr(flag_row, 2, "FLAGS: (parse error)", curses.color_pair(4))
        else: stdscr.addstr(flag_row, 2, "FLAGS: none yet", curses.color_pair(7))
    # Agent summary
    agent_row = flag_row + 1
    if agent_row < h - 3:
        st = load_agent_state()
        al = f"AGENT: {st.get('total_approvals', 0)} approved, {st.get('total_rejections', 0)} rejected"
        if pend: al += f" | ⏳ {len(pend)} pending"
        stdscr.addstr(agent_row, 2, al, curses.color_pair(3))
    # Message
    msg_row = agent_row + 1
    if msg and msg_row < h - 2:
        stdscr.addstr(msg_row, 2, msg[:w - 3], msg_color)
    # Prompt at bottom
    prompt = "> " + input_buf
    stdscr.addstr(h - 1, 0, prompt[:w - 1], curses.A_BOLD)
    stdscr.move(h - 1, min(len(prompt), w - 1))


def render_stage_view(stdscr, h, w, tab_index):
    si = STAGES[tab_index - 1]; name = si["name"]; st = stage_state[name]; session = st["tmux_session"]
    _render_tab_bar(stdscr, 0, w)
    status = st["status"]
    color = {"running": curses.color_pair(2) | curses.A_BOLD, "done": curses.color_pair(3), "pending": curses.color_pair(5), "killed": curses.color_pair(4), "failed": curses.color_pair(4), "queued": curses.color_pair(5)}.get(status, curses.color_pair(1))
    header = f"  {name}  [{status}]  {st['current_task'][:max(0, w - 30)]}"
    stdscr.addstr(1, 0, header[:w - 1], color)
    stdscr.addstr(2, 0, "  " + "-" * min(w - 2, 80), curses.color_pair(6))
    lines = capture_pane(session) if session and tmux_session_exists(session) else [f"[{name} not running - no terminal to capture]"]
    visible = lines[-(h - 4):] if len(lines) > h - 4 else lines
    for i, line in enumerate(visible):
        row = 3 + i
        if row >= h - 1: break
        stdscr.addstr(row, 2, line[:w - 3])
    stdscr.addstr(h - 1, 0, "  [Tab] next | [Shift+Tab] prev | [0-6] jump | [q] dash | enter:cmd", curses.color_pair(7))


def render_agent_view(stdscr, h, w):
    _render_tab_bar(stdscr, 0, w)
    stdscr.addstr(1, 2, "  A U T O N O M O U S   A G E N T", curses.color_pair(6) | curses.A_BOLD)
    stdscr.addstr(2, 2, "-" * min(w - 4, 62), curses.color_pair(6))
    row = 4
    pend = pending_approvals()
    stdscr.addstr(row, 2, f"  PENDING APPROVALS ({len(pend)})", curses.A_BOLD); row += 1
    if pend:
        for a in pend:
            cmd = a.get("command", "?")[:max(0, w - 44)]
            stdscr.addstr(row, 4, f"  [{a['id']}] {a.get('tool','?')} → {a.get('target','?')}  ({a.get('created_at','?')[:16]})"); row += 1
            if row < h - 3: stdscr.addstr(row, 6, f"    {cmd}"); row += 1
    else:
        stdscr.addstr(row, 4, "  (none)", curses.color_pair(7)); row += 1
    row += 1
    insights = load_insights(); ri = insights[-10:] if insights else []
    stdscr.addstr(row, 2, f"  INSIGHTS ({len(ri)} shown)", curses.A_BOLD); row += 1
    icons = {"info": "📊", "warning": "⚠️", "critical": "🚨", "success": "✅"}
    if ri:
        for ins in ri:
            stdscr.addstr(row, 4, f"  {icons.get(ins.get('type',''),'•')} {ins.get('message','?')[:max(0, w - 34)]}"); row += 1
    else:
        stdscr.addstr(row, 4, "  (none yet)", curses.color_pair(7)); row += 1
    row += 1
    state = load_agent_state(); dec = state.get("decision_log", [])[-10:]
    stdscr.addstr(row, 2, f"  DECISION LOG ({len(dec)} shown)  [Total: {state.get('total_approvals',0)} approved / {state.get('total_rejections',0)} rejected]", curses.A_BOLD); row += 1
    if dec:
        for d in dec:
            ac = curses.color_pair(2) if d.get("action", "") == "approved" else curses.color_pair(4)
            line = f"  [{d.get('time','?')[:16]}] {d.get('action','?').upper():8s}  {d.get('tool','?')} → {d.get('target','?')}"
            if d.get("detail"): line += f"  ({d['detail']})"
            stdscr.addstr(row, 4, line[:w - 3], ac); row += 1
    else:
        stdscr.addstr(row, 4, "  (no decisions yet)", curses.color_pair(7)); row += 1
    prompt = "> " + input_buf
    stdscr.addstr(h - 1, 0, prompt[:w - 1], curses.A_BOLD)
    stdscr.move(h - 1, min(len(prompt), w - 1))


def run_tui(stdscr):
    global current_tab, input_buf, msg, msg_color
    curses.curs_set(0); curses.noecho(); curses.cbreak()
    stdscr.nodelay(True); stdscr.keypad(True)
    curses.start_color(); curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_WHITE, -1)
    curses.init_pair(2, curses.COLOR_GREEN, -1)
    curses.init_pair(3, curses.COLOR_CYAN, -1)
    curses.init_pair(4, curses.COLOR_RED, -1)
    curses.init_pair(5, curses.COLOR_YELLOW, -1)
    curses.init_pair(6, curses.COLOR_MAGENTA, -1)
    curses.init_pair(7, curses.COLOR_BLUE, -1)
    stage_state["discovery"]["status"] = "queued"
    if spawn_stage("discovery"):
        msg = "[auto] discovery started"
        msg_color = curses.color_pair(2)
    else:
        msg = "[!] Failed to start discovery"
        msg_color = curses.color_pair(4)
    last_poll = 0.0
    max_tab = len(STAGES) + 1
    while True:
        now = time.time()
        if now - last_poll >= POLL_INTERVAL:
            update_statuses(); last_poll = now
        ch = stdscr.getch()
        if ch != -1:
            if ch == 9:
                current_tab = (current_tab + 1) % (max_tab + 1); msg = ""
            elif ch == curses.KEY_BTAB:
                current_tab = (current_tab - 1) % (max_tab + 1); msg = ""
            elif ch in (ord('0'), ord('1'), ord('2'), ord('3'), ord('4'), ord('5'), ord('6')):
                current_tab = ch - ord('0'); msg = ""
            elif ch == ord('q'):
                current_tab = 0; msg = ""
            # FIX: Process input on ANY tab, not just dashboard
            if ch in (curses.KEY_ENTER, 10, 13):
                cmd = input_buf.strip(); input_buf = ""
                if cmd:
                    result = handle_command(cmd)
                    if result: msg, msg_color = result
                    update_statuses()
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                if input_buf: input_buf = input_buf[:-1]
            elif 32 <= ch < 127:
                input_buf += chr(ch)
        stdscr.erase(); h, w = stdscr.getmaxyx()
        if current_tab == 0:
            render_dashboard(stdscr, h, w)
        elif 1 <= current_tab <= len(STAGES):
            render_stage_view(stdscr, h, w, current_tab)
        elif current_tab == len(STAGES) + 1:
            render_agent_view(stdscr, h, w)
        stdscr.refresh()
        time.sleep(0.05)


def main():
    global scope_file
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <targets_csv> [passive|chaos]")
        sys.exit(1)
    scope_file = sys.argv[1]
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if len(sys.argv) > 2:
        recon_mode = sys.argv[2].lower()
    if shutil.which("tmux") is None:
        print("[!] tmux not found. Run inside WSL: wsl -d kali-linux")
        sys.exit(1)
    leftover = subprocess.run(
        ["bash", "-c", f"tmux list-sessions -F '{{{{session_name}}}}' 2>/dev/null | grep ^{TMUX_BASE}_"],
        capture_output=True, text=True
    ).stdout.strip().splitlines()
    if leftover:
        print(f"[!] Killing {len(leftover)} leftover session(s)")
        for sess in leftover:
            subprocess.run(["tmux", "kill-session", "-t", sess], capture_output=True)
        print("    [v] Cleaned up")
    init_state()
    try:
        curses.wrapper(run_tui)
    except KeyboardInterrupt:
        pass
    except curses.error as e:
        print(f"\n[curses error]: {e}")
        print("Close any other terminal/curses processes and try again.")
        sys.exit(1)


if __name__ == "__main__":
    main()