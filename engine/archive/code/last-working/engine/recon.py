#!/usr/bin/env python3
"""
recon.py — Interactive recon orchestrator (Kali tools only).

Usage:
    python3 recon.py ./scope/hackerone_assets.txt

Commands (at the prompt):
    recon_mode = passive   (default, no packets to target)
    recon_mode = chaos     (passive + active)
    run                    run all tools for all targets
    run <tool>             run one tool for all targets
    run <tool> <target>    run one tool for one target
    tools                  list available tools
    targets                list loaded targets
    status                 show completed runs
    quit                   exit
"""

import csv
import argparse
import json
import re
import argparse
import shutil
import subprocess
import sys
import time
import datetime
import os
from pathlib import Path

# ─── Config ───────────────────────────────────────────────────────────────────

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"
WORDLIST = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"
NMAP_TIMEOUT = 600

# ─── State ────────────────────────────────────────────────────────────────────

recon_mode = "passive"
resume_mode = False
targets: list[dict] = []
completed: list[str] = []  # log of "tool/target" entries
STATUS_DIR = OUTPUT_DIR / ".status"
CHECKPOINT_FILE = STATUS_DIR / "recon.checkpoint.json"


def load_checkpoint():
    try:
        return json.loads(CHECKPOINT_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_checkpoint(checkpoint):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    temporary = CHECKPOINT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(checkpoint, indent=2))
    temporary.replace(CHECKPOINT_FILE)


def save_tool_inventory(inventory):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    path = STATUS_DIR / "recon.tool_inventory.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(inventory, indent=2))
    temporary.replace(path)


def checkpoint_key(tool, target):
    return f"{tool}|{target}"


def set_status(task: str):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / "recon.status").write_text(task)


def set_subtask(tool: str, status: str, task: str = ""):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    path = STATUS_DIR / "recon.subtasks.json"
    entries = {}
    if path.exists():
        try:
            entries = json.loads(path.read_text())
        except json.JSONDecodeError:
            entries = {}
    entries[tool] = {
        "status": status,
        "task": task,
        "updated_at": datetime.datetime.now().isoformat(),
    }
    path.write_text(json.dumps(entries, indent=2))


# ─── Target parsing ───────────────────────────────────────────────────────────

def parse_targets(filepath: str) -> list[dict]:
    result = []
    with open(filepath, "r") as f:
        reader = csv.reader(f)
        for row in reader:
            raw = row[0].strip() if row else ""
            if not raw or raw.startswith("#"):
                continue
            is_wildcard = raw.startswith("*.")
            domain = raw.lstrip("*.")
            result.append({
                "raw": raw,
                "domain": domain,
                "is_wildcard": is_wildcard,
            })
    return result


def sanitize(name: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]', '_', name)


def out_path(tool: str, target: str) -> Path:
    d = OUTPUT_DIR / tool
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{sanitize(target)}.txt"


def run(cmd: list[str], timeout: int = 300, **kwargs) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        return (r.stdout + "\n" + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT after {timeout}s]"
    except FileNotFoundError:
        return f"[ERROR: {cmd[0]} not found]"
    except Exception as e:
        return f"[ERROR: {e}]"


def write_output(tool: str, target: str, content: str):
    path = out_path(tool, target)
    path.write_text(content)
    completed.append(f"{tool}/{sanitize(target)}")
    set_subtask(tool, "done", f"{tool}/{sanitize(target)}")
    set_status(f"{tool}: finished {sanitize(target)}")
    print(f"  ✓ {tool}/{sanitize(target)}.txt ({len(content.splitlines())} lines)")


# ─── Tool modules ─────────────────────────────────────────────────────────────

def tool_subfinder(t: dict):
    out = run(["subfinder", "-d", t["domain"], "-silent", "-all"])
    write_output("subfinder", t["raw"], out)


def tool_amass_passive(t: dict):
    out = run(["amass", "enum", "-passive", "-d", t["domain"]], timeout=600)
    write_output("amass_passive", t["raw"], out)


def tool_crtsh(t: dict):
    domain = t["domain"]
    out = run(["curl", "-s", f"https://crt.sh/?q=%25.{domain}&output=json"], timeout=60)
    try:
        data = json.loads(out)
        names = set()
        for cert in data:
            for n in cert.get("name_value", "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n:
                    names.add(n)
        out = "\n".join(sorted(names))
    except Exception:
        pass
    write_output("crtsh", t["raw"], out)


def tool_certspotter(t: dict):
    domain = t["domain"]
    out = run([
        "curl", "-s",
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    ], timeout=60)
    try:
        data = json.loads(out)
        names = set()
        for cert in data:
            for n in cert.get("dns_names", []):
                n = n.lower().lstrip("*.")
                if n:
                    names.add(n)
        out = "\n".join(sorted(names))
    except Exception:
        pass
    write_output("certspotter", t["raw"], out)


def tool_theharvester(t: dict):
    out = run(["theHarvester", "-d", t["domain"], "-b", "all", "-f", "all"], timeout=300)
    write_output("theharvester", t["raw"], out)


def tool_whois(t: dict):
    out = run(["whois", t["domain"]], timeout=30)
    write_output("whois", t["raw"], out)


def tool_urlscan(t: dict):
    domain = t["domain"]
    out = run([
        "curl", "-s",
        f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
    ], timeout=30)
    write_output("urlscan", t["raw"], out)


# ── Active tools ──

def tool_dns_records(t: dict):
    records = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "CNAME"]
    domain = t["domain"]
    lines = []
    for rtype in records:
        result = run(["dig", "+short", "+noall", "+answer", rtype, domain])
        lines.append(f"=== {rtype} {domain} ===")
        lines.append(result if result else "(none)")
        lines.append("")
    write_output("dns_records", t["raw"], "\n".join(lines))


def tool_dig_reverse(t: dict):
    domain = t["domain"]
    a_out = run(["dig", "+short", "A", domain])
    aaaa_out = run(["dig", "+short", "AAAA", domain])
    ips = [ip for ip in (a_out + aaaa_out).splitlines() if ip.strip()]
    lines = []
    for ip in ips:
        ip = ip.strip()
        rev = run(["dig", "+short", "-x", ip])
        lines.append(f"{ip} -> {rev if rev else '(no PTR)'}")
    write_output("dig_reverse", t["raw"], "\n".join(lines) if lines else "(no IPs found)")


def tool_dnsrecon(t: dict):
    domain = t["domain"]
    results = []
    results.append("=== STANDARD ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "std"], timeout=120))
    results.append("=== BRUTE FORCE ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "brute", "-D", WORDLIST], timeout=600))
    results.append("=== AXFR ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "axfr"], timeout=60))
    results.append("=== REVERSE ===")
    results.append(run(["dnsrecon", "-d", domain, "-t", "rev"], timeout=120))
    write_output("dnsrecon", t["raw"], "\n".join(results))


def tool_amass_active(t: dict):
    cmd = ["amass", "enum", "-active", "-d", t["domain"],
           "-brute", "-w", WORDLIST,
           "-min-for-recursive", "5"]
    out = run(cmd, timeout=900)
    write_output("amass_active", t["raw"], out)


def tool_nmap(t: dict):
    target = t["domain"]
    cmd = [
        "nmap", "-sS", "-sV", "-sC",
        "--script", "vuln",
        "-Pn", "-T3",
        "--max-retries", "2",
        "-oN", "-",
        target
    ]
    out = run(cmd, timeout=NMAP_TIMEOUT)
    write_output("nmap", t["raw"], out)


def tool_whatweb(t: dict):
    domain = t["domain"]
    out = run(["whatweb", f"https://{domain}", "--no-color"], timeout=60)
    write_output("whatweb", t["raw"], out)


def tool_wafw00f(t: dict):
    domain = t["domain"]
    out = run(["wafw00f", f"https://{domain}", "--no-color"], timeout=60)
    write_output("wafw00f", t["raw"], out)


def tool_testssl(t: dict):
    domain = t["domain"]
    out = run(["testssl.sh", "--quiet", "--noctls", f"{domain}:443"], timeout=300)
    write_output("testssl", t["raw"], out)


# ─── Registry ─────────────────────────────────────────────────────────────────

TOOLS = {
    "subfinder":       (tool_subfinder,       "passive"),
    "amass_passive":   (tool_amass_passive,   "passive"),
    "crtsh":           (tool_crtsh,           "passive"),
    "certspotter":     (tool_certspotter,     "passive"),
    "theharvester":    (tool_theharvester,    "passive"),
    "whois":           (tool_whois,           "passive"),
    "urlscan":         (tool_urlscan,         "passive"),
    "dns_records":     (tool_dns_records,     "active"),
    "dig_reverse":     (tool_dig_reverse,     "active"),
    "dnsrecon":        (tool_dnsrecon,        "active"),
    "amass_active":    (tool_amass_active,    "active"),
    "nmap":            (tool_nmap,            "active"),
    "whatweb":         (tool_whatweb,         "active"),
    "wafw00f":         (tool_wafw00f,         "active"),
    "testssl":         (tool_testssl,         "active"),
}


# ─── Command handlers ─────────────────────────────────────────────────────────

def cmd_recon_mode(args: str):
    global recon_mode
    m = re.match(r"recon_mode\s*=\s*(\w+)", args)
    if not m:
        print(f"  Current: recon_mode = {recon_mode}")
        return
    val = m.group(1).lower()
    if val not in ("passive", "chaos"):
        print(f"  Invalid. Use: recon_mode = passive | chaos")
        return
    recon_mode = val
    print(f"  recon_mode = {val}")


def cmd_run(args: str):
    parts = args.split()
    if not parts:
        # run all
        tool_names = [n for n, (_, mode) in TOOLS.items()
                      if mode == "passive" or recon_mode == "chaos"]
        for t in targets:
            for tn in tool_names:
                _exec_tool(tn, t)
        return

    tool_name = parts[0]
    if tool_name not in TOOLS:
        print(f"  Unknown tool: {tool_name}. Use 'tools' to list.")
        return

    tool_mode = TOOLS[tool_name][1]
    if tool_mode == "active" and recon_mode != "chaos":
        print(f"  ✗ '{tool_name}' is active. Set recon_mode = chaos first.")
        return

    if len(parts) >= 2:
        # run for specific target
        target_raw = parts[1]
        match = [t for t in targets if t["raw"] == target_raw or t["domain"] == target_raw]
        if not match:
            print(f"  Target not found: {target_raw}")
            return
        _exec_tool(tool_name, match[0])
    else:
        # run for all targets
        for t in targets:
            _exec_tool(tool_name, t)


def _exec_tool(tool_name: str, t: dict):
    tool_fn, _ = TOOLS[tool_name]
    key = checkpoint_key(tool_name, t["raw"])
    checkpoint = load_checkpoint()
    output = out_path(tool_name, t["raw"])
    if resume_mode and checkpoint.get(key, {}).get("status") == "done" and output.exists():
        print(f"  = {tool_name}/{t['raw']} already checkpointed")
        completed.append(f"{tool_name}/{sanitize(t['raw'])}")
        inventory_path = STATUS_DIR / "recon.tool_inventory.json"
        try:
            inventory = json.loads(inventory_path.read_text())
        except (OSError, json.JSONDecodeError):
            inventory = {}
        inventory.setdefault("tools", {})[tool_name] = {
            "status": "resumed",
            "target": t["raw"],
            "output": str(output),
        }
        save_tool_inventory(inventory)
        return
    checkpoint[key] = {
        "status": "running",
        "started_at": datetime.datetime.now().isoformat(),
    }
    save_checkpoint(checkpoint)
    set_subtask(tool_name, "running", t["raw"])
    set_status(f"{tool_name}: running {t['raw']}")
    print(f"  → {tool_name}/{t['raw']} ...", end=" ", flush=True)
    start = time.time()
    try:
        tool_fn(t)
        output_text = output.read_text(encoding="utf-8", errors="replace")
        status = ("failed" if output_text.startswith(
            ("[ERROR:", "[TIMEOUT", "[EXCEPTION:")) else "done")
        checkpoint = load_checkpoint()
        checkpoint[key] = {
            "status": status,
            "output": str(output),
            "duration_seconds": round(time.time() - start, 3),
            "finished_at": datetime.datetime.now().isoformat(),
        }
        save_checkpoint(checkpoint)
        set_subtask(tool_name, status, t["raw"])
        inventory_path = STATUS_DIR / "recon.tool_inventory.json"
        inventory = {}
        if inventory_path.exists():
            try:
                inventory = json.loads(inventory_path.read_text())
            except json.JSONDecodeError:
                inventory = {}
        inventory.setdefault("tools", {})[tool_name] = {
            "status": status,
            "target": t["raw"],
            "output": str(output),
            "duration_seconds": round(time.time() - start, 3),
        }
        save_tool_inventory(inventory)
    except Exception as e:
        write_output(tool_name, t["raw"], f"[EXCEPTION: {e}]")
        checkpoint = load_checkpoint()
        checkpoint[key] = {
            "status": "failed",
            "error": str(e),
            "finished_at": datetime.datetime.now().isoformat(),
        }
        save_checkpoint(checkpoint)
        set_subtask(tool_name, "failed", str(e))
    print(f"({time.time() - start:.1f}s)")


def cmd_tools(_args: str):
    print(f"\n  {'Tool':<20} {'Mode':<8}")
    print(f"  {'─' * 28}")
    for name, (_, mode) in TOOLS.items():
        active_mark = " ← active" if mode == "active" and recon_mode == "chaos" else ""
        print(f"  {name:<20} {mode:<8}{active_mark}")
    print()


def cmd_targets(_args: str):
    print(f"\n  {len(targets)} target(s):")
    for t in targets:
        wc = " [wildcard]" if t["is_wildcard"] else ""
        print(f"    {t['raw']}{wc}")
    print()


def cmd_status(_args: str):
    if not completed:
        print("  Nothing run yet.")
        return
    print(f"\n  {len(completed)} run(s) completed:")
    for c in completed[-20:]:  # last 20
        print(f"    {c}")
    if len(completed) > 20:
        print(f"    ... and {len(completed) - 20} more")
    print()


# ─── REPL ─────────────────────────────────────────────────────────────────────

BANNER = """
╔══════════════════════════════════════════════╗
║  RECON — interactive orchestrator           ║
╠══════════════════════════════════════════════╣
║  recon_mode = passive | chaos               ║
║  run [tool] [target]                        ║
║  tools | targets | status                   ║
║  quit                                       ║
╚══════════════════════════════════════════════╝
"""


def repl():
    print(BANNER)
    set_status("recon REPL ready")
    while True:
        try:
            line = input(f"recon[{recon_mode}]> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Bye.")
            break

        if not line:
            continue
        if line.lower() in ("quit", "exit", "q"):
            print("  Bye.")
            break

        if line.startswith("recon_mode"):
            cmd_recon_mode(line)
        elif line.startswith("run"):
            args = line[3:].strip()
            cmd_run(args)
        elif line.lower() == "tools":
            cmd_tools(line)
        elif line.lower() == "targets":
            cmd_targets(line)
        elif line.lower() == "status":
            cmd_status(line)
        else:
            print(f"  Unknown command: {line}\n  Try: recon_mode, run, tools, targets, status, quit")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Recon stage")
    parser.add_argument("targets_csv")
    parser.add_argument("--mode", choices=("passive", "chaos"), default="passive")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--tool", choices=tuple(TOOLS))
    args = parser.parse_args()

    filepath = args.targets_csv
    global targets, recon_mode, resume_mode
    recon_mode = args.mode
    resume_mode = args.resume or os.environ.get("BOUNTYFLOW_RESUME") == "1"
    targets = parse_targets(filepath)
    print(f"[*] {len(targets)} target(s) loaded from {filepath}")
    print(f"[*] Mode: {recon_mode} (change with 'recon_mode = chaos')\n")

    binaries = {
        "subfinder": "subfinder", "amass_passive": "amass", "crtsh": None,
        "certspotter": None, "theharvester": "theHarvester", "whois": "whois",
        "urlscan": None, "dns_records": "dig", "dig_reverse": "dig",
        "dnsrecon": "dnsrecon", "amass_active": "amass", "nmap": "nmap",
        "whatweb": "whatweb", "wafw00f": "wafw00f", "testssl": "testssl.sh",
    }
    inventory = {
        "mode": recon_mode,
        "target_count": len(targets),
        "tools": {
            name: {
                "mode": mode,
                "available": True if not binaries.get(name) else bool(shutil.which(binaries[name])),
                "status": ("pending" if mode == "passive" or recon_mode == "chaos"
                           else "skipped: active mode disabled"),
            }
            for name, (_, mode) in TOOLS.items()
        },
        "updated_at": datetime.datetime.now().isoformat(),
    }
    save_tool_inventory(inventory)

    if args.once:
        set_status(f"running {args.tool or 'all'} recon tools")
        cmd_run(args.tool or "")
        set_status("finished")
        return
    repl()


if __name__ == "__main__":
    main()   