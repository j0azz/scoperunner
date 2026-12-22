#!/usr/bin/env python3
"""Fast low-hanging-fruit checks."""

import csv
import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
STATUS_DIR = ROOT / "output" / ".status"
OUT_DIR = ROOT / "output" / "lhfg"
CHECKPOINT_FILE = STATUS_DIR / "lhfg.checkpoint.json"
RESUME = os.environ.get("BOUNTYFLOW_RESUME") == "1"


def set_status(task, subtask=None, status=None):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / "lhfg.status").write_text(task)
    if subtask:
        path = STATUS_DIR / "lhfg.subtasks.json"
        entries = {}
        if path.exists():
            try:
                entries = json.loads(path.read_text())
            except json.JSONDecodeError:
                entries = {}
        entries[subtask] = {
            "status": status or "running",
            "task": task,
            "updated_at": datetime.now().isoformat(),
        }
        path.write_text(json.dumps(entries, indent=2))


def read_checkpoint():
    try:
        return json.loads(CHECKPOINT_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def write_checkpoint(value):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    temporary = CHECKPOINT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temporary.replace(CHECKPOINT_FILE)


def targets_from_scope(path):
    targets = []
    scope = Path(path)
    if not scope.exists():
        return targets
    with scope.open("r", encoding="utf-8", errors="replace") as handle:
        reader = csv.reader(handle)
        for row in reader:
            if not row:
                continue
            value = row[0].strip().strip("*").strip(".")
            if value and not value.startswith("#"):
                targets.append(value)
    return sorted(set(targets))


def run_tool(name, command, output_file, timeout=600):
    checkpoint = read_checkpoint()
    if RESUME and checkpoint.get(name, {}).get("status") == "done" and output_file.exists():
        set_status(f"{name}: resumed from checkpoint", name, "done")
        return 0

    set_status(f"{name}: running", name, "running")
    print(f"[lhfg] running {name}")
    try:
        proc = subprocess.run(command, capture_output=True,
                              text=True, timeout=timeout)
        state = "done" if proc.returncode == 0 else "failed"
        result = {
            "command": command,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except FileNotFoundError as error:
        state = "failed"
        result = {"command": command, "error": str(error)}
    except subprocess.TimeoutExpired as error:
        state = "failed"
        result = {"command": command, "error": f"timeout after {timeout}s",
                  "stdout": error.stdout, "stderr": error.stderr}
    (OUT_DIR / f"{name}-run.json").write_text(
        json.dumps(result, indent=2, default=str), encoding="utf-8")
    set_status(f"{name}: {state}", name, state)
    checkpoint[name] = {
        "status": state,
        "output": str(output_file),
        "updated_at": datetime.now().isoformat(),
    }
    write_checkpoint(checkpoint)
    return 0 if state == "done" else 1


def main():
    parser = argparse.ArgumentParser(description="LHFG stage")
    parser.add_argument("scope")
    parser.add_argument("--tool", choices=("httpx", "dnsx", "nuclei"))
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    targets = targets_from_scope(args.scope)
    target_file = OUT_DIR / "targets.txt"
    target_file.write_text("\n".join(targets) + ("\n" if targets else ""),
                           encoding="utf-8")
    set_status("loading targets", "lhfg", "running")

    if not targets:
        set_status("no targets found", "lhfg", "failed")
        (OUT_DIR / "FLAGS.json").write_text("[]", encoding="utf-8")
        return 1

    if args.tool in (None, "httpx") and shutil.which("httpx"):
        run_tool(
            "httpx",
            ["httpx", "-l", str(target_file), "-silent",
             "-o", str(OUT_DIR / "httpx.txt")],
            OUT_DIR / "httpx.txt",
        )
    elif args.tool in (None, "httpx"):
        (OUT_DIR / "httpx-run.json").write_text(
            json.dumps({"status": "unavailable", "tool": "httpx"}, indent=2),
            encoding="utf-8")
    if args.tool in (None, "dnsx") and shutil.which("dnsx"):
        run_tool(
            "dnsx",
            ["dnsx", "-l", str(target_file), "-silent",
             "-json", "-o", str(OUT_DIR / "dnsx.jsonl")],
            OUT_DIR / "dnsx.jsonl",
        )
    elif args.tool in (None, "dnsx"):
        (OUT_DIR / "dnsx-run.json").write_text(
            json.dumps({"status": "unavailable", "tool": "dnsx"}, indent=2),
            encoding="utf-8")
    if args.tool in (None, "nuclei") and shutil.which("nuclei"):
        run_tool(
            "nuclei",
            ["nuclei", "-l", str(target_file), "-silent",
             "-severity", "critical,high",
             "-jsonl", "-o", str(OUT_DIR / "nuclei.jsonl")],
            OUT_DIR / "nuclei.jsonl",
            timeout=900,
        )
    elif args.tool in (None, "nuclei"):
        (OUT_DIR / "nuclei-run.json").write_text(
            json.dumps({"status": "unavailable", "tool": "nuclei"}, indent=2),
            encoding="utf-8")

    flags = []
    nuclei_file = OUT_DIR / "nuclei.jsonl"
    if nuclei_file.exists():
        for line in nuclei_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                try:
                    finding = json.loads(line)
                except json.JSONDecodeError:
                    finding = {"finding": line.strip()}
                info = finding.get("info", {})
                flags.append({
                    "severity": info.get("severity", finding.get("severity", "unknown")),
                    "source": "nuclei",
                    "finding": finding,
                    "confirmed": False,
                })
    (OUT_DIR / "FLAGS.json").write_text(json.dumps(flags, indent=2),
                                        encoding="utf-8")
    set_status(f"finished: {len(flags)} findings", "lhfg", "done")
    print(f"[lhfg] finished: {len(flags)} findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
