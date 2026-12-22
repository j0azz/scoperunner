#!/usr/bin/env python3
"""
Kali vuln scanner orchestrator.
Input:  wordlist file (one subdomain/URL per line)
Output: JSON/JSONL reports in ./reports/
"""

import subprocess
import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

# ─── Config ───────────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
_parser = argparse.ArgumentParser(description="Vulnerability assessment stage")
_parser.add_argument("targets", nargs="?", default=str(ROOT / "targets.txt"))
_parser.add_argument(
    "--tool",
    choices=("normalize", "httpx", "dnsx", "nmap", "nuclei",
             "katana", "ffuf", "nikto"),
)
_args = _parser.parse_args()
WORDLIST = Path(_args.targets).resolve()
SELECTED_TOOL = _args.tool
OUTDIR   = str(ROOT / "reports" / datetime.now().strftime("%Y%m%d_%H%M%S"))
os.makedirs(OUTDIR, exist_ok=True)
STATUS_DIR = str(ROOT / "output" / ".status")
os.makedirs(STATUS_DIR, exist_ok=True)
CHECKPOINT_FILE = os.path.join(STATUS_DIR, "vulnassess.checkpoint.json")
RESUME = os.environ.get("BOUNTYFLOW_RESUME") == "1"
if RESUME:
    previous_runs = sorted(
        path for path in os.listdir(ROOT / "reports")
        if os.path.isdir(os.path.join(ROOT / "reports", path))
        and path[:8].isdigit()
    ) if os.path.isdir(ROOT / "reports") else []
    if previous_runs:
        OUTDIR = str(ROOT / "reports" / previous_runs[-1])
        os.makedirs(OUTDIR, exist_ok=True)


def read_checkpoint():
    try:
        with open(CHECKPOINT_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def save_checkpoint(value):
    temporary = CHECKPOINT_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2)
    os.replace(temporary, CHECKPOINT_FILE)


def set_vuln_status(task, subtask=None, substatus=None):
    with open(os.path.join(STATUS_DIR, "vulnassess.status"), "w") as f:
        f.write(task)
    if subtask:
        path = os.path.join(STATUS_DIR, "vulnassess.subtasks.json")
        entries = {}
        if os.path.exists(path):
            try:
                with open(path) as f:
                    entries = json.load(f)
            except json.JSONDecodeError:
                entries = {}
        entries[subtask] = {
            "status": substatus or "running",
            "task": task,
            "updated_at": datetime.now().isoformat(),
        }
        with open(path, "w") as f:
            json.dump(entries, f, indent=2)

def run(cmd, outfile=None, timeout=3600):
    """Run a command, tee output to a file, return exit code."""
    print(f"\n{'='*60}\n$ {cmd}\n{'='*60}")
    subtask = None
    text = str(outfile or cmd).lower()
    for name in ("httpx", "dnsx", "nmap", "nuclei", "katana", "ffuf", "nikto"):
        if name in text:
            subtask = name
            break
    if SELECTED_TOOL and SELECTED_TOOL != subtask:
        return 0
    checkpoint = read_checkpoint()
    key = subtask or os.path.basename(outfile or "assessment")
    if RESUME and checkpoint.get(key, {}).get("status") == "done" and outfile and os.path.exists(outfile):
        set_vuln_status(f"{key}: resumed from checkpoint", key, "done")
        print(f"[resume] skipping completed {key}")
        return 0
    set_vuln_status(f"{subtask or 'assessment'}: running", subtask, "running")
    try:
        with open(outfile, "w", encoding="utf-8") as f:
            proc = subprocess.run(
                cmd, shell=True, stdout=f, stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        returncode = proc.returncode
    except subprocess.TimeoutExpired as error:
        with open(outfile, "a", encoding="utf-8") as f:
            f.write(f"\n[timeout after {timeout}s]\n")
        returncode = -1
    except OSError as error:
        with open(outfile, "a", encoding="utf-8") as f:
            f.write(f"\n[execution error: {error}]\n")
        returncode = -2

    status = "done" if returncode == 0 else "failed"
    checkpoint[key] = {
        "status": status,
        "command": cmd,
        "output": outfile,
        "exit_code": returncode,
        "updated_at": datetime.now().isoformat(),
    }
    save_checkpoint(checkpoint)
    print(f"[done] exit={returncode} → {outfile}")
    set_vuln_status(
        f"{subtask or 'assessment'}: "
        f"{'finished' if returncode == 0 else 'failed'}",
        subtask,
        status,
    )
    return returncode

# ─── Step 1: Normalize targets (strip schemes, dedupe) ───────────────────────
targets = set()
with open(WORDLIST) as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Scope CSVs and plain text lists both work: take the first CSV field.
        target = line.split(",", 1)[0].strip().strip('"')
        targets.add(target)
set_vuln_status("normalize: finished", "normalize", "done")

target_file = os.path.join(OUTDIR, "targets.txt")
with open(target_file, "w") as f:
    f.write("\n".join(sorted(targets)) + "\n")
print(f"[+] {len(targets)} unique targets")

# ─── Step 2: httpx — probe live hosts (JSON) ─────────────────────────────────
run(
    f"httpx -l {target_file} -silent -sc -title -td -tech-detect "
    f"-follow-redirects -json",
    os.path.join(OUTDIR, "httpx.jsonl")
)

# ─── Step 3: dnsx — DNS records / CNAMEs (JSON) ──────────────────────────────
run(
    f"dnsx -l {target_file} -silent -cname -a -aaaa -mx -ns -resp -json",
    os.path.join(OUTDIR, "dnsx.jsonl")
)

# ─── Step 4: nmap — port scan + NSE vuln scripts (XML) ───────────────────────
run(
    f"nmap -sV -sC --script=vuln -oX {os.path.join(OUTDIR, 'nmap.xml')} "
    f"--open -T4 $(cat {target_file} | head -100)",
    os.path.join(OUTDIR, "nmap_stdout.txt"),
    timeout=7200
)

# ─── Step 5: nuclei — main vuln scanner (JSONL) ──────────────────────────────
run(
    f"nuclei -l {target_file} -silent "
    f"-severity low,medium,high,critical "
    f"-rate-limit 150 -retries 2 "
    f"-jsonl",
    os.path.join(OUTDIR, "nuclei.jsonl"),
    timeout=7200
)

# ─── Step 6: katana — crawl for endpoints (JSONL) ────────────────────────────
run(
    f"katana -l {target_file} -silent -d 3 -jc -json",
    os.path.join(OUTDIR, "katana.jsonl"),
    timeout=7200
)

# ─── Step 7: ffuf — directory brute-force (JSON) ─────────────────────────────
# Only run on httpx-confirmed live hosts
live_file = os.path.join(OUTDIR, "live_hosts.txt")
if SELECTED_TOOL in (None, "ffuf", "nikto"):
    subprocess.run(
        f'cat {os.path.join(OUTDIR, "httpx.jsonl")} | '
        f'jq -r ".url" | sort -u > {live_file}',
        shell=True
    )

run(
    f"ffuf -c 'ffuf-{datetime.now().strftime('%s')}' "
    f"-H 'Accept: text/html' "
    f'-fs 404 '
    f'-w /usr/share/wordlists/dirb/common.txt '
    f'-u {{URL}}/{{FUF}} '
    f'-of json -o {os.path.join(OUTDIR, "ffuf.json")} '
    f'$(cat {live_file} | head -50 | sed "s|^|URL=|")',
    os.path.join(OUTDIR, "ffuf_stdout.txt"),
    timeout=7200
)

# ─── Step 8: nikto — legacy web misconfigs (JSON) ────────────────────────────
run(
    f"nikto -h $(head -1 {live_file}) -Format json -output "
    f"{os.path.join(OUTDIR, 'nikto.json')}",
    os.path.join(OUTDIR, "nikto_stdout.txt"),
    timeout=3600
)

# ─── Summary ──────────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"[+] Reports in: {OUTDIR}/")
for f in sorted(os.listdir(OUTDIR)):
    size = os.path.getsize(os.path.join(OUTDIR, f))
    print(f"    {f:30s} {size:>10,} bytes")
print(f"{'='*60}")
set_vuln_status(f"finished: {len(targets)} targets", "report", "done")