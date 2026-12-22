#!/usr/bin/env python3
"""
recon.py — Interactive recon orchestrator (Kali tools only).

Usage:
    python3 recon.py ./assets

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

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import datetime
import os
import ipaddress
import threading
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

from task_store import (
    append_task_event,
    compact_task_checkpoint,
    flush_task_events,
    read_task_checkpoint,
)
from tooling import run_tool
from worker_pool import (
    current_worker,
    run_parallel_tools,
    run_workers,
    set_current_command,
)

# ─── Config ───────────────────────────────────────────────────────────────────

ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "output"
ASSET_INVENTORY_DIR = ROOT / "assets"
WORDLIST_CANDIDATES = (
    Path("/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt"),
    Path("/usr/share/wordlists/dirb/common.txt"),
    Path("/usr/share/dirb/wordlists/common.txt"),
)
WORDLIST = str(next(
    (path for path in WORDLIST_CANDIDATES if path.is_file()),
    WORDLIST_CANDIDATES[1],
))
NMAP_TIMEOUT = 600
PLATFORM_HOSTS = ("hackerone.com", "bugcrowd.com")
last_parse_summary: dict = {}
execution_context = threading.local()
STATE_LOCK = threading.RLock()
COMMAND_LOCK = threading.Lock()

# ─── State ────────────────────────────────────────────────────────────────────

recon_mode = "passive"
resume_mode = False
targets: list[dict] = []
completed: list[str] = []  # log of "tool/target" entries
STATUS_DIR = OUTPUT_DIR / ".status"
CHECKPOINT_FILE = STATUS_DIR / "recon.checkpoint.json"
CHECKPOINT_EVENTS_FILE = STATUS_DIR / "recon.checkpoint.jsonl"
EXECUTIONS_FILE = STATUS_DIR / "recon.commands.jsonl"
CURRENT_COMMAND_FILE = STATUS_DIR / "recon.current_command.json"


def load_checkpoint():
    with STATE_LOCK:
        try:
            return read_task_checkpoint(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE)
        except (OSError, json.JSONDecodeError):
            return {}


def save_checkpoint(checkpoint):
    compact_task_checkpoint(
        CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint, STATE_LOCK)


def save_tool_inventory(inventory):
    with STATE_LOCK:
        STATUS_DIR.mkdir(parents=True, exist_ok=True)
        path = STATUS_DIR / "recon.tool_inventory.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(inventory, indent=2))
        temporary.replace(path)


def checkpoint_key(tool, target):
    return f"{tool}|{target}"


def set_status(task: str):
    with STATE_LOCK:
        STATUS_DIR.mkdir(parents=True, exist_ok=True)
        (STATUS_DIR / "recon.status").write_text(task)


def set_subtask(tool: str, status: str, task: str = ""):
    with STATE_LOCK:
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
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(entries, indent=2))
        temporary.replace(path)


# ─── Target parsing ───────────────────────────────────────────────────────────

def _scope_is_true(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    return str(value or "").strip().lower() in {
        "true", "yes", "1", "in scope", "in-scope", "eligible",
    }


def _asset_in_scope(asset: dict) -> bool:
    value = asset.get("in_scope")
    if value is not None:
        return _scope_is_true(value)
    fields = asset.get("fields")
    if isinstance(fields, dict):
        normalized = {
            re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_"): item
            for key, item in fields.items()
        }
        for key in ("in_scope", "scope_status", "scope"):
            if key in normalized:
                return _scope_is_true(normalized[key])
    return False


def _valid_hostname(hostname: str) -> bool:
    try:
        hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return False
    if not hostname or len(hostname) > 253:
        return False
    try:
        ipaddress.ip_address(hostname)
        return False
    except ValueError:
        pass
    labels = hostname.split(".")
    return all(
        label and len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    )


def _normalize_asset(asset: dict, platform: str, program: str) -> dict | None:
    identifier = str(asset.get("identifier") or "").strip()
    asset_type = str(asset.get("asset_type") or "").strip().lower()
    if not identifier or not _asset_in_scope(asset):
        return None

    is_url = identifier.lower().startswith(("http://", "https://"))
    is_wildcard = identifier.startswith("*.")
    web_types = ("url", "domain", "subdomain", "hostname", "wildcard", "web")
    if not (is_url or is_wildcard or any(kind in asset_type for kind in web_types)):
        return None
    if is_wildcard and "wildcard" not in asset_type:
        asset_type = "wildcard"
    if is_url:
        parsed = urlsplit(identifier)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        try:
            parsed.port
        except ValueError:
            return None
        host = parsed.hostname.lower().rstrip(".")
        target_url = urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or "/",
                                 parsed.query, ""))
        target_type = "url"
    else:
        host_value = identifier[2:] if is_wildcard else identifier
        if "://" in host_value or "/" in host_value or "@" in host_value:
            return None
        parsed = urlsplit("//" + host_value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.port is not None or not host:
            return None
        target_type = "wildcard" if is_wildcard else "domain"
        target_url = ""
        if "url" in asset_type and not is_wildcard:
            target_type = "url"
            target_url = f"https://{host}/"

    if not _valid_hostname(host):
        return None
    if any(host == blocked or host.endswith("." + blocked)
           for blocked in PLATFORM_HOSTS):
        return None
    if target_type == "wildcard":
        domain = host
    else:
        domain = host
    return {
        "raw": identifier,
        "domain": domain,
        "url": target_url,
        "target_type": target_type,
        "asset_type": asset.get("asset_type", ""),
        "is_wildcard": target_type == "wildcard",
        "platform": platform,
        "program": program,
    }


def parse_targets(filepath: str) -> list[dict]:
    global last_parse_summary
    path = Path(filepath)
    allowed_files = {
        "hackerone_assets.json": "hackerone",
        "bugcrowd_assets.json": "bugcrowd",
    }
    if path.is_dir():
        inventory_paths = [
            path / filename for filename in allowed_files if (path / filename).is_file()
        ]
    elif path.name in allowed_files and path.suffix.lower() == ".json":
        inventory_paths = [path]
    else:
        raise ValueError(
            "Recon accepts only Radar's per-platform asset JSON files; "
            "scope lists and bbp-sites files are not valid recon input."
        )
    if not inventory_paths:
        raise ValueError(f"No per-platform asset JSON files found in {path}")

    result = []
    totals = {"assets": 0, "in_scope": 0, "out_of_scope": 0,
              "unsupported": 0, "platform_urls": 0}
    seen = {}
    for inventory_path in inventory_paths:
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        platform = allowed_files[inventory_path.name]
        if (not isinstance(inventory, dict)
                or inventory.get("schema") != "bountyflow.bbp-site-assets.v1"
                or inventory.get("site") != platform
                or not isinstance(inventory.get("programs"), dict)):
            raise ValueError(f"Unsupported or malformed BBP asset inventory: {inventory_path}")
        for program, record in inventory["programs"].items():
            if not isinstance(record, dict) or record.get("status") == "failed":
                continue
            assets = record.get("assets", [])
            if not isinstance(assets, list):
                continue
            for asset in assets:
                if not isinstance(asset, dict):
                    continue
                totals["assets"] += 1
                if not _asset_in_scope(asset):
                    totals["out_of_scope"] += 1
                    continue
                totals["in_scope"] += 1
                target = _normalize_asset(asset, platform, program)
                if target is None:
                    identifier = str(asset.get("identifier") or "").lower()
                    if any(host in identifier for host in PLATFORM_HOSTS):
                        totals["platform_urls"] += 1
                    else:
                        totals["unsupported"] += 1
                    continue
                key = (target["target_type"], target["raw"].lower())
                if key in seen:
                    prior = seen[key]
                    source = (target["platform"], target["program"])
                    prior["sources"].append({"platform": source[0], "program": source[1]})
                    continue
                target["sources"] = [{"platform": platform, "program": program}]
                seen[key] = target
                result.append(target)
    last_parse_summary = {
        **totals,
        "targets": len(result),
        "inventory": [str(item) for item in inventory_paths],
    }
    return result


def sanitize(name: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]', '_', name)


def out_path(tool: str, target: str) -> Path:
    d = OUTPUT_DIR / tool
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{sanitize(target)}.txt"


def _record_command(cmd, status, started_at, **details):
    EXECUTIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    execution = getattr(execution_context, "current", {})
    record = {
        "procedure": execution.get("tool", "recon"),
        "status": status,
        "targets": [execution.get("target", "")],
        "command": [str(part) for part in cmd],
        "started_at": started_at,
        "timestamp": datetime.datetime.now().isoformat(),
        **details,
    }
    with COMMAND_LOCK:
        with EXECUTIONS_FILE.open("a", encoding="utf-8") as output:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def _current_command_path() -> Path:
    worker = current_worker()
    if worker and worker.get("stage") == "recon":
        return STATUS_DIR / (
            f"recon.current_command.{worker['tool']}."
            f"{worker['worker_id']:02d}.json"
        )
    return CURRENT_COMMAND_FILE


def run(cmd: list[str], timeout: int = 300, **kwargs) -> str:
    started_at = datetime.datetime.now().isoformat()
    execution = getattr(execution_context, "current", {})
    command_file = _current_command_path()
    set_current_command(cmd)
    command_file.parent.mkdir(parents=True, exist_ok=True)
    current = {
        "procedure": execution.get("tool", "recon"),
        "status": "running",
        "targets": [execution.get("target", "")],
        "command": [str(part) for part in cmd],
        "started_at": started_at,
        "timestamp": started_at,
    }
    temporary = command_file.with_suffix(".tmp")
    temporary.write_text(json.dumps(current, ensure_ascii=False), encoding="utf-8")
    temporary.replace(command_file)
    try:
        r = run_tool(
            cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        _record_command(
            cmd, "done" if r.returncode == 0 else "failed", started_at,
            exit_code=r.returncode,
        )
        return (r.stdout + "\n" + r.stderr).strip()
    except subprocess.TimeoutExpired as error:
        _record_command(cmd, "failed", started_at, error=f"timeout after {timeout}s")
        return f"[TIMEOUT after {timeout}s]"
    except FileNotFoundError as error:
        _record_command(cmd, "failed", started_at, error=str(error))
        return f"[ERROR: {error}]"
    except Exception as e:
        _record_command(cmd, "failed", started_at, error=str(e))
        return f"[ERROR: {e}]"
    finally:
        command_file.unlink(missing_ok=True)


def write_output(tool: str, target: str, content: str):
    path = out_path(tool, target)
    path.write_text(content)
    with STATE_LOCK:
        completed.append(f"{tool}/{sanitize(target)}")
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
    query = (f'page.url:"{t["url"]}"' if t.get("url")
             else f'domain:{t["domain"]}')
    out = run([
        "curl", "-s",
        f"https://urlscan.io/api/v1/search/?q={quote(query, safe='')}"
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
    target = t.get("url") or f"https://{t['domain']}"
    out = run(["whatweb", target, "--no-color"], timeout=60)
    write_output("whatweb", t["raw"], out)


def tool_wafw00f(t: dict):
    target = t.get("url") or f"https://{t['domain']}"
    out = run(["wafw00f", target, "--no-color"], timeout=60)
    write_output("wafw00f", t["raw"], out)


def tool_testssl(t: dict):
    domain = t["domain"]
    binary = shutil.which("testssl.sh") or "testssl"
    out = run([binary, "--quiet", "--noctls", f"{domain}:443"], timeout=300)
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
        tool_names = [n for n, (_, mode) in TOOLS.items()
                      if mode == "passive" or recon_mode == "chaos"]
        jobs = []
        for tool_name in tool_names:
            candidates = [
                target for target in targets
                if tool_name in _compatible_tools(target, [tool_name])
            ]
            if candidates:
                jobs.append((
                    tool_name,
                    lambda name=tool_name, values=candidates:
                    _run_recon_tool(name, values),
                ))
        failures = run_parallel_tools(jobs, stage="recon")
        for tool_name, error in failures.items():
            message = f"tool queue failed: {error}"
            set_subtask(tool_name, "failed", message)
            set_status(f"{tool_name}: {message}")
        summary = f"{len(jobs)} independent Recon tool queue(s) finished"
        if failures:
            summary += f"; {len(failures)} failed"
        set_status(summary)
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
        if tool_name not in _compatible_tools(match[0], [tool_name]):
            print(f"  '{tool_name}' is not safe for this in-scope asset type")
            return
        _run_recon_tool(tool_name, match)
    else:
        candidates = [
            target for target in targets
            if tool_name in _compatible_tools(target, [tool_name])
        ]
        _run_recon_tool(tool_name, candidates)


def _run_recon_tool(tool_name: str, candidates: list[dict]) -> None:
    if not candidates:
        return
    run_workers(
        "recon", tool_name, candidates,
        lambda target, _worker_id: _exec_tool(tool_name, target),
        target_label=lambda target: target["raw"],
    )
    flush_task_events(CHECKPOINT_EVENTS_FILE)
    checkpoint = load_checkpoint()
    states = [
        checkpoint.get(checkpoint_key(tool_name, target["raw"]), {})
        for target in candidates
    ]
    failed = sum(1 for entry in states if entry.get("status") == "failed")
    completed_count = sum(
        1 for entry in states if entry.get("status") in ("done", "failed"))
    status = "failed" if failed else "done"
    summary = (
        f"{completed_count}/{len(candidates)} targets finished"
        + (f"; {failed} failed" if failed else "")
    )
    set_subtask(tool_name, status, summary)
    set_status(f"{tool_name}: {summary}")


def _compatible_tools(target: dict, requested: list[str]) -> list[str]:
    if target["target_type"] == "url":
        allowed = {"urlscan", "whatweb", "wafw00f"}
    elif target["target_type"] == "wildcard":
        allowed = {"subfinder", "amass_passive", "crtsh", "certspotter"}
    else:
        return requested
    return [name for name in requested if name in allowed]


def _exec_tool(tool_name: str, t: dict):
    tool_fn, _ = TOOLS[tool_name]
    key = checkpoint_key(tool_name, t["raw"])
    output = out_path(tool_name, t["raw"])
    with STATE_LOCK:
        checkpoint = load_checkpoint()
        if (resume_mode and checkpoint.get(key, {}).get("status") == "done"
                and output.exists()):
            completed.append(f"{tool_name}/{sanitize(t['raw'])}")
            return "done"
        checkpoint[key] = {
            "status": "running",
            "started_at": datetime.datetime.now().isoformat(),
        }
        append_task_event(
            CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint,
            key, checkpoint[key], STATE_LOCK)
    set_subtask(tool_name, "running", t["raw"])
    set_status(f"{tool_name}: running {t['raw']}")
    start = time.time()
    execution_context.current = {"tool": tool_name, "target": t["raw"]}
    status = "failed"
    try:
        tool_fn(t)
        output_text = output.read_text(encoding="utf-8", errors="replace")
        status = ("failed" if output_text.startswith(
            ("[ERROR:", "[TIMEOUT", "[EXCEPTION:")) else "done")
        with STATE_LOCK:
            checkpoint = load_checkpoint()
            checkpoint[key] = {
                "status": status,
                "output": str(output),
                "duration_seconds": round(time.time() - start, 3),
                "finished_at": datetime.datetime.now().isoformat(),
            }
            append_task_event(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint,
                key, checkpoint[key], STATE_LOCK)
            inventory_path = STATUS_DIR / "recon.tool_inventory.json"
            inventory = {}
            if inventory_path.exists():
                try:
                    inventory = json.loads(inventory_path.read_text())
                except (OSError, json.JSONDecodeError):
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
        with STATE_LOCK:
            checkpoint = load_checkpoint()
            checkpoint[key] = {
                "status": "failed",
                "error": str(e),
                "finished_at": datetime.datetime.now().isoformat(),
            }
            append_task_event(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint,
                key, checkpoint[key], STATE_LOCK)
        status = "failed"
    finally:
        execution_context.current = {}
    return status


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
    parser.add_argument("asset_inventory", nargs="?", default=str(ASSET_INVENTORY_DIR))
    parser.add_argument("--mode", choices=("passive", "chaos"), default="passive")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--tool", choices=tuple(TOOLS))
    args = parser.parse_args()

    filepath = args.asset_inventory
    global targets, recon_mode, resume_mode
    recon_mode = args.mode
    resume_mode = args.resume or os.environ.get("BOUNTYFLOW_RESUME") == "1"
    try:
        targets = parse_targets(filepath)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        set_status(f"failed: {error}")
        print(f"[recon] input error: {error}", file=sys.stderr)
        return 2
    print(f"[*] {len(targets)} in-scope web target(s) loaded from {filepath}")
    print(f"[*] Asset filtering: {last_parse_summary}")
    print(f"[*] Mode: {recon_mode} (change with 'recon_mode = chaos')\n")

    binaries = {
        "subfinder": "subfinder", "amass_passive": "amass", "crtsh": None,
        "certspotter": None, "theharvester": "theHarvester", "whois": "whois",
        "urlscan": None, "dns_records": "dig", "dig_reverse": "dig",
        "dnsrecon": "dnsrecon", "amass_active": "amass", "nmap": "nmap",
        "whatweb": "whatweb", "wafw00f": "wafw00f",
        "testssl": ("testssl.sh", "testssl"),
    }
    inventory = {
        "mode": recon_mode,
        "target_count": len(targets),
        "asset_filter": last_parse_summary,
        "tools": {
            name: {
                "mode": mode,
                "available": (
                    True if not binaries.get(name) else any(
                        shutil.which(binary)
                        for binary in (
                            binaries[name]
                            if isinstance(binaries[name], tuple)
                            else (binaries[name],)
                        )
                    )
                ),
                "status": ("pending" if mode == "passive" or recon_mode == "chaos"
                           else "skipped: active mode disabled"),
            }
            for name, (_, mode) in TOOLS.items()
        },
        "updated_at": datetime.datetime.now().isoformat(),
    }
    save_tool_inventory(inventory)

    if not targets:
        message = (
            "failed: no supported in-scope web assets in Radar inventory "
            f"(total={last_parse_summary.get('assets', 0)}, "
            f"out_of_scope={last_parse_summary.get('out_of_scope', 0)}, "
            f"unsupported={last_parse_summary.get('unsupported', 0)})"
        )
        set_status(message)
        print(f"[recon] {message}", file=sys.stderr)
        return 2

    if args.once:
        set_status(f"running {args.tool or 'all'} recon tools")
        cmd_run(args.tool or "")
        set_status("finished")
        return
    repl()


if __name__ == "__main__":
    main()   