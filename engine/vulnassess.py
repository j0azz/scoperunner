#!/usr/bin/env python3
"""Continuously assess ready, in-scope assets with vulnerability tools."""

import argparse
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from tooling import run_tool


ROOT = Path(__file__).resolve().parent
ASSET_DIR = ROOT / "assets"
STATUS_DIR = ROOT / "output" / ".status"
OUT_DIR = ROOT / "reports" / datetime.now().strftime("%Y%m%d") / "vulnassess"
COPY_DIR = STATUS_DIR / "vulnassess_asset_copies"
RESULTS_DIR = OUT_DIR / "results"
CHECKPOINT_FILE = STATUS_DIR / "vulnassess.checkpoint.json"
POLL_SECONDS = 10
PLATFORM_HOSTS = ("hackerone.com", "bugcrowd.com")
TECHNIQUES = (
    "normalize", "subfinder", "httpx", "dnsx", "nmap", "nuclei",
    "katana", "ffuf", "nikto",
)
WORDLIST_CANDIDATES = (
    Path("/usr/share/wordlists/dirb/common.txt"),
    Path("/usr/share/dirb/wordlists/common.txt"),
    Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
)
TOOL_ACTIVITIES = {
    "normalize": "normalizing",
    "subfinder": "enumerating subdomains for",
    "httpx": "probing HTTP services on",
    "dnsx": "resolving DNS for",
    "nmap": "scanning ports and services on",
    "nuclei": "running vulnerability templates against",
    "katana": "crawling",
    "ffuf": "discovering web content on",
    "nikto": "checking web servers on",
}


def _atomic_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, default=str),
                         encoding="utf-8")
    temporary.replace(path)


def set_status(task, subtask=None, status=None):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / "vulnassess.status").write_text(task, encoding="utf-8")
    if subtask:
        path = STATUS_DIR / "vulnassess.subtasks.json"
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            entries = {}
        entries[subtask] = {
            "status": status or "running",
            "task": task,
            "updated_at": datetime.now().isoformat(),
        }
        _atomic_json(path, entries)


def read_checkpoint():
    try:
        value = json.loads(CHECKPOINT_FILE.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_checkpoint(value):
    _atomic_json(CHECKPOINT_FILE, value)


class AssetCopies:
    """Private atomic snapshots keep this stage out of Radar's live files."""

    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._source_stats = {}
        self._digests = {}
        self.errors = []

    def refresh(self):
        COPY_DIR.mkdir(parents=True, exist_ok=True)
        errors = []
        sources = sorted(ASSET_DIR.glob("*_assets.json")) if ASSET_DIR.exists() else []
        present = {source.name for source in sources}
        changed = False
        with self._lock:
            for source in sources:
                try:
                    stat = source.stat()
                    source_stat = (stat.st_mtime_ns, stat.st_size)
                    destination = COPY_DIR / source.name
                    if (self._source_stats.get(source.name) == source_stat
                            and destination.is_file()):
                        continue
                    temporary = destination.with_suffix(destination.suffix + ".tmp")
                    shutil.copyfile(source, temporary)
                    after = source.stat()
                    if (after.st_mtime_ns, after.st_size) != source_stat:
                        temporary.unlink(missing_ok=True)
                        errors.append(
                            f"{source.name}: changed during snapshot; retrying")
                        continue
                    digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
                    temporary.replace(destination)
                    previous_digest = self._digests.get(source.name)
                    self._source_stats[source.name] = source_stat
                    self._digests[source.name] = digest
                    changed = changed or digest != previous_digest
                except OSError as error:
                    errors.append(f"{source.name}: {error}")
            for name in set(self._digests) - present:
                copied = COPY_DIR / name
                try:
                    copied.unlink(missing_ok=True)
                except OSError as error:
                    errors.append(f"{copied.name}: {error}")
                self._source_stats.pop(name, None)
                self._digests.pop(name, None)
                changed = True
            self.errors = errors
        return changed

    def start(self):
        self.refresh()

        def refresh_loop():
            while not self._stop.wait(POLL_SECONDS):
                self.refresh()

        self._thread = threading.Thread(
            target=refresh_loop, name="vulnassess-asset-copies", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def current(self):
        with self._lock:
            paths = {
                name: COPY_DIR / name
                for name in self._digests
                if (COPY_DIR / name).is_file()
            }
            return tuple(sorted(self._digests.items())), paths


def _truth(value):
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {
        "true", "yes", "1", "ready", "ready_to_scan", "in scope", "in-scope",
    }


def _hostname(value):
    try:
        host = value.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return ""
    if not host or len(host) > 253:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    labels = host.split(".")
    if not all(
        label and len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return ""
    if any(host == blocked or host.endswith("." + blocked)
           for blocked in PLATFORM_HOSTS):
        return ""
    return host


def _asset_target(asset, source_file, program, platform):
    if not isinstance(asset, dict) or not _truth(asset.get("in_scope")):
        return None
    fields = asset.get("fields")
    ready = asset.get("ready_to_scan")
    if ready is None and isinstance(fields, dict):
        ready = fields.get("ready_to_scan")
    if ready is not None and not _truth(ready):
        return None

    identifier = str(asset.get("identifier") or "").strip()
    asset_type = str(asset.get("asset_type") or "").strip().lower()
    if not identifier:
        return None
    wildcard = identifier.startswith("*.") or "wildcard" in asset_type
    is_url = identifier.lower().startswith(("http://", "https://"))
    if wildcard:
        raw_host = identifier[2:] if identifier.startswith("*.") else identifier
        host = _hostname(raw_host)
        kind = "wildcard"
        web_url = ""
    elif is_url:
        try:
            parsed = urlsplit(identifier)
        except ValueError:
            return None
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        host = _hostname(parsed.hostname)
        kind = "url"
        web_url = urlunsplit((
            parsed.scheme.lower(), parsed.netloc, parsed.path or "/",
            parsed.query, "",
        ))
    elif "url" in asset_type or any(
        item in asset_type for item in ("domain", "subdomain", "hostname", "web")
    ):
        if "://" in identifier or "/" in identifier or "@" in identifier:
            return None
        host = _hostname(identifier)
        kind = "url" if "url" in asset_type else "domain"
        web_url = f"https://{host}/" if host else ""
    else:
        return None
    if not host:
        return None

    fingerprint_data = json.dumps(asset, sort_keys=True, ensure_ascii=False,
                                  default=str)
    fingerprint = hashlib.sha256(fingerprint_data.encode("utf-8")).hexdigest()
    identity = "\0".join((source_file, platform, program, identifier, kind))
    key = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return {
        "key": key,
        "fingerprint": fingerprint,
        "source_file": source_file,
        "platform": platform,
        "program": program,
        "identifier": identifier,
        "asset_type": asset.get("asset_type", ""),
        "kind": kind,
        "host": host,
        "web_url": web_url or f"https://{host}/",
    }


def targets_from_copies(copies):
    targets = []
    errors = []
    for filename, path in sorted(copies.items()):
        try:
            inventory = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            errors.append(f"{filename}: cannot read asset copy: {error}")
            continue
        if (not isinstance(inventory, dict)
                or inventory.get("schema") != "bountyflow.bbp-site-assets.v1"
                or not isinstance(inventory.get("programs"), dict)):
            errors.append(f"{filename}: unsupported asset-copy schema")
            continue
        platform = str(inventory.get("site") or filename.split("_", 1)[0])
        for program, record in inventory["programs"].items():
            if not isinstance(record, dict) or record.get("status") == "failed":
                continue
            for asset in record.get("assets", []):
                target = _asset_target(asset, filename, str(program), platform)
                if target:
                    targets.append(target)
    unique = {}
    for target in targets:
        unique.setdefault(target["key"], target)
    return list(unique.values()), errors


def _task_key(tool, target):
    return f"{tool}:{target['key']}:{target.get('scan_target', '')}"


def _pending_targets(tool, targets, tasks):
    pending = []
    for target in targets:
        previous = tasks.get(_task_key(tool, target), {})
        if previous.get("fingerprint") != target["fingerprint"]:
            pending.append(target)
    return pending


def _target_summary(targets):
    identifiers = sorted({
        str(target.get("identifier") or target.get("host") or "")
        for target in targets
    } - {""})
    if not identifiers:
        return f"{len(targets)} target(s)"
    shown = ", ".join(identifiers[:3])
    remaining = len(identifiers) - 3
    return shown + (f", +{remaining} more" if remaining > 0 else "")


def _activity_message(tool, status, targets):
    activity = TOOL_ACTIVITIES.get(tool, "processing")
    return f"{tool}: {status}; {activity} {_target_summary(targets)}"


def _run_command(tool, command, output_file, target_file, pending, tasks,
                 checkpoint, timeout):
    set_status(
        _activity_message(tool, "running", pending), tool, "running")
    run_file = output_file.with_suffix(".run.json")
    details = {
        "command": command,
        "status": "running",
        "tool": tool,
        "targets": [target["identifier"] for target in pending],
        "target_file": str(target_file),
        "output_file": str(output_file),
        "started_at": datetime.now().isoformat(),
    }
    _atomic_json(run_file, details)
    try:
        result = run_tool(
            command, capture_output=True, text=True, timeout=timeout)
        state = "done" if result.returncode == 0 else "failed"
        details = {
            "command": command,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except FileNotFoundError as error:
        state = "failed"
        details = {"command": command, "error": str(error)}
    except subprocess.TimeoutExpired as error:
        state = "failed"
        details = {
            "command": command,
            "error": f"timeout after {timeout}s",
            "stdout": error.stdout,
            "stderr": error.stderr,
        }
    except OSError as error:
        state = "failed"
        details = {"command": command, "error": str(error)}

    details.update({
        "status": state,
        "tool": tool,
        "targets": [target["identifier"] for target in pending],
        "target_file": str(target_file),
        "output_file": str(output_file),
        "updated_at": datetime.now().isoformat(),
    })
    _atomic_json(run_file, details)
    for target in pending:
        tasks[_task_key(tool, target)] = {
            "fingerprint": target["fingerprint"],
            "status": state,
            "output": str(output_file),
            "updated_at": datetime.now().isoformat(),
        }
    checkpoint["tasks"] = tasks
    write_checkpoint(checkpoint)
    message = _activity_message(tool, state, pending)
    if state == "failed":
        reason = details.get("error") or details.get("stderr")
        if not reason:
            reason = f"exit code {details.get('exit_code', 'unknown')}"
        message += "; " + str(reason).strip().replace("\n", " ")[:300]
    set_status(message, tool, state)
    return state, output_file


def _run_batch(tool, targets, tasks, checkpoint, target_value,
               make_command, timeout=900, extension=".jsonl"):
    pending = _pending_targets(tool, targets, tasks)
    if not pending:
        return None
    values = sorted({target_value(target) for target in pending
                     if target_value(target)})
    if not values:
        return None
    digest = hashlib.sha256(
        json.dumps([(target["key"], target["fingerprint"])
                    for target in pending], sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    input_dir = RESULTS_DIR / "inputs"
    output_dir = RESULTS_DIR / tool
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    target_file = input_dir / f"{tool}-{digest}.txt"
    target_file.write_text("\n".join(values) + "\n", encoding="utf-8")
    output_file = output_dir / f"{tool}-{digest}{extension}"
    return _run_command(
        tool, make_command(target_file, output_file), output_file,
        target_file, pending, tasks, checkpoint, timeout)


def _wildcard_targets(targets, tasks, checkpoint, copies, source_signature):
    discovered = []
    for target in targets:
        if target["kind"] != "wildcard":
            continue
        key = _task_key("subfinder", target)
        previous = tasks.get(key, {})
        if previous.get("fingerprint") == target["fingerprint"]:
            names = previous.get("targets", [])
            status = previous.get("status")
        else:
            digest = hashlib.sha256(
                f"{target['key']}:{target['fingerprint']}".encode("utf-8")
            ).hexdigest()[:16]
            output_dir = RESULTS_DIR / "subfinder"
            output_dir.mkdir(parents=True, exist_ok=True)
            output_file = output_dir / f"subfinder-{digest}.txt"
            command = ["subfinder", "-d", target["host"], "-silent", "-all"]
            run_file = output_file.with_suffix(".run.json")
            details = {
                "command": command,
                "status": "running",
                "tool": "subfinder",
                "targets": [target["identifier"]],
                "output_file": str(output_file),
                "started_at": datetime.now().isoformat(),
            }
            _atomic_json(run_file, details)
            set_status(
                _activity_message("subfinder", "running", [target]),
                "subfinder", "running")
            try:
                result = run_tool(
                    command, capture_output=True, text=True, timeout=900)
                status = "done" if result.returncode == 0 else "failed"
                output_text = result.stdout
                details = {
                    "command": command,
                    "status": status,
                    "exit_code": result.returncode,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                }
            except FileNotFoundError as error:
                status, output_text = "failed", ""
                details = {"command": command, "error": str(error)}
            except subprocess.TimeoutExpired as error:
                status, output_text = "failed", ""
                details = {
                    "command": command,
                    "error": "timeout after 900s",
                    "stdout": error.stdout,
                    "stderr": error.stderr,
                }
            except OSError as error:
                status, output_text = "failed", ""
                details = {"command": command, "error": str(error)}
            names = []
            for line in output_text.splitlines():
                host = _hostname(line.strip())
                if host and host.endswith("." + target["host"]):
                    names.append(host)
            names = sorted(set(names))
            output_file.write_text("\n".join(names) + ("\n" if names else ""),
                                   encoding="utf-8")
            details.update({
                "status": status,
                "tool": "subfinder",
                "targets": [target["identifier"]],
                "output_file": str(output_file),
                "updated_at": datetime.now().isoformat(),
            })
            _atomic_json(run_file, details)
            tasks[key] = {
                "fingerprint": target["fingerprint"],
                "status": status,
                "targets": names,
                "output": str(output_file),
                "updated_at": datetime.now().isoformat(),
            }
            checkpoint["tasks"] = tasks
            write_checkpoint(checkpoint)
            message = (
                f"subfinder: {status}; enumerated {target['identifier']}; "
                f"found {len(names)} in-scope subdomain(s)"
            )
            if status == "failed":
                reason = details.get("error") or details.get("stderr")
                if not reason:
                    reason = f"exit code {details.get('exit_code', 'unknown')}"
                message += "; " + str(reason).strip().replace("\n", " ")[:300]
            set_status(message, "subfinder", status)

        if copies.current()[0] != source_signature:
            set_status("asset copy changed during subdomain enumeration",
                       "assets", "running")
            return None
        if status != "done":
            continue
        for host in names:
            sub_target = dict(target)
            sub_target.update({
                "key": hashlib.sha256(
                    f"{target['key']}:{host}".encode("utf-8")
                ).hexdigest(),
                "fingerprint": hashlib.sha256(
                    f"{target['fingerprint']}:{host}".encode("utf-8")
                ).hexdigest(),
                "identifier": host,
                "kind": "subdomain",
                "host": host,
                "web_url": f"https://{host}/",
                "scan_target": host,
            })
            discovered.append(sub_target)
    return discovered


def _live_http_targets(targets, tasks):
    live = []
    seen = set()
    for target in targets:
        entry = tasks.get(_task_key("httpx", target), {})
        if entry.get("status") != "done" or not entry.get("output"):
            continue
        output = Path(entry["output"])
        try:
            lines = output.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            set_status(f"cannot read httpx result {output.name}: {error}",
                       "httpx", "failed")
            continue
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            candidate = record.get("url") or record.get("input")
            if not isinstance(candidate, str):
                continue
            parsed = urlsplit(candidate if "://" in candidate
                              else f"https://{candidate}")
            host = _hostname(parsed.hostname or "")
            if host != target["host"]:
                continue
            live_url = urlunsplit((
                parsed.scheme.lower() if parsed.scheme else "https",
                parsed.netloc,
                parsed.path or "/",
                parsed.query,
                "",
            ))
            key = (target["key"], live_url)
            if key in seen:
                continue
            seen.add(key)
            live_target = dict(target)
            live_target["live_url"] = live_url
            live_target["scan_target"] = live_url
            live.append(live_target)
    return live


def _run_per_target(tool, targets, tasks, checkpoint, command_builder,
                    timeout=900, extension=".txt"):
    for target in targets:
        pending = _pending_targets(tool, [target], tasks)
        if not pending:
            continue
        digest = hashlib.sha256(
            f"{target['key']}:{target['fingerprint']}".encode("utf-8")
        ).hexdigest()[:16]
        input_dir = RESULTS_DIR / "inputs"
        output_dir = RESULTS_DIR / tool
        input_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)
        target_file = input_dir / f"{tool}-{digest}.txt"
        target_file.write_text(target["live_url"] + "\n", encoding="utf-8")
        output_file = output_dir / f"{tool}-{digest}{extension}"
        _run_command(
            tool, command_builder(target, output_file), output_file,
            target_file, pending, tasks, checkpoint, timeout)


def _write_targets(targets):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    values = sorted({
        target["web_url"] for target in targets
        if target["kind"] != "wildcard"
    })
    temporary = OUT_DIR / "targets.txt.tmp"
    temporary.write_text("\n".join(values) + ("\n" if values else ""),
                         encoding="utf-8")
    temporary.replace(OUT_DIR / "targets.txt")


def _normalize_targets(targets, tasks, checkpoint):
    pending = _pending_targets("normalize", targets, tasks)
    if not pending:
        set_status("normalize: no changed web targets",
                   "normalize", "idle")
        return
    output_dir = RESULTS_DIR / "normalize"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "targets.txt"
    values = sorted({target["web_url"] for target in pending})
    temporary = output_file.with_suffix(".txt.tmp")
    temporary.write_text("\n".join(values) + ("\n" if values else ""),
                         encoding="utf-8")
    temporary.replace(output_file)
    for target in pending:
        tasks[_task_key("normalize", target)] = {
            "fingerprint": target["fingerprint"],
            "status": "done",
            "output": str(output_file),
            "updated_at": datetime.now().isoformat(),
        }
    checkpoint["tasks"] = tasks
    write_checkpoint(checkpoint)
    set_status(
        f"normalize: wrote {len(values)} normalized web targets",
        "normalize", "done")


def process_snapshot(copy_manager, source_signature, snapshot_paths,
                     selected_tool, checkpoint):
    targets, errors = targets_from_copies(snapshot_paths)
    for error in errors:
        print(f"[vulnassess] asset input error: {error}", flush=True)
    if not targets:
        _write_targets(targets)
        task = ("asset input errors: " + "; ".join(errors)
                if errors else "waiting for ready_to_scan in-scope web assets")
        set_status(task, "assets", "failed" if errors else "idle")
        return True

    tasks = checkpoint.setdefault("tasks", {})
    if selected_tool == "normalize":
        wildcard_targets = []
    else:
        wildcard_targets = _wildcard_targets(
            targets, tasks, checkpoint, copy_manager, source_signature)
        if wildcard_targets is None:
            return False
    scan_targets = [target for target in targets
                    if target["kind"] != "wildcard"] + wildcard_targets
    _write_targets(targets + wildcard_targets)
    web_targets = [target for target in scan_targets
                   if target["kind"] in ("url", "domain", "subdomain")]
    host_targets = [target for target in scan_targets
                    if target["kind"] in ("domain", "subdomain")]
    selected = TECHNIQUES if selected_tool is None else (selected_tool,)
    if "normalize" in selected:
        _normalize_targets(scan_targets, tasks, checkpoint)

    builders = {
        "httpx": (
            lambda source, output: [
                "httpx", "-l", str(source), "-silent", "-json",
                "-o", str(output),
            ],
            lambda target: target["web_url"],
        ),
        "dnsx": (
            lambda source, output: [
                "dnsx", "-l", str(source), "-silent", "-json",
                "-o", str(output),
            ],
            lambda target: target["host"],
        ),
        "nmap": (
            lambda source, output: [
                "nmap", "-Pn", "-sV", "-oX", str(output), "-iL", str(source),
            ],
            lambda target: target["host"],
        ),
        "nuclei": (
            lambda source, output: [
                "nuclei", "-l", str(source), "-silent", "-jsonl",
                "-o", str(output),
            ],
            lambda target: target["web_url"],
        ),
        "katana": (
            lambda source, output: [
                "katana", "-list", str(source), "-silent", "-jsonl",
                "-o", str(output),
            ],
            lambda target: target["web_url"],
        ),
    }

    need_httpx = "httpx" in selected or any(
        tool in selected for tool in ("ffuf", "nikto"))
    if need_httpx:
        builder, target_value = builders["httpx"]
        _run_batch("httpx", web_targets, tasks, checkpoint, target_value,
                   builder, timeout=600)

    for tool in selected:
        if tool == "httpx":
            continue
        if tool in builders:
            builder, target_value = builders[tool]
            candidates = host_targets if tool in ("dnsx", "nmap") else web_targets
            _run_batch(tool, candidates, tasks, checkpoint, target_value,
                       builder, timeout=1200 if tool == "nmap" else 900,
                       extension=".xml" if tool == "nmap" else ".jsonl")

    if any(tool in selected for tool in ("ffuf", "nikto")):
        live_targets = [
            target for target in _live_http_targets(web_targets, tasks)
            if target["kind"] in ("domain", "subdomain")
        ]
        for tool in selected:
            if tool == "ffuf":
                wordlist = next(
                    (path for path in WORDLIST_CANDIDATES if path.is_file()),
                    None,
                )
                if wordlist is None:
                    set_status(
                        "ffuf: required wordlist missing; install the dirb package",
                        "ffuf", "failed")
                    continue

                def ffuf_command(target, output):
                    return [
                        "ffuf", "-u", target["live_url"].rstrip("/") + "/FUZZ",
                        "-w", str(wordlist), "-noninteractive", "-of", "json",
                        "-o", str(output),
                    ]

                _run_per_target(
                    tool, live_targets, tasks, checkpoint, ffuf_command,
                    timeout=900, extension=".json")
            elif tool == "nikto":
                _run_per_target(
                    tool, live_targets, tasks, checkpoint,
                    lambda target, output: [
                        "nikto", "-host", target["live_url"],
                        "-output", str(output), "-Format", "json",
                    ],
                    timeout=1200, extension=".json")

    task = f"monitoring {len(targets)} ready assets"
    if errors:
        task += "; asset input errors: " + "; ".join(errors)
    set_status(task, "assets", "failed" if errors else "idle")
    return True


def main():
    parser = argparse.ArgumentParser(
        description="Continuous vulnerability assessment asset monitor")
    parser.add_argument("scope", nargs="?", help="Accepted for orchestrator compatibility")
    parser.add_argument("--tool", choices=TECHNIQUES)
    args = parser.parse_args()

    for directory in (OUT_DIR, COPY_DIR, RESULTS_DIR, STATUS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    checkpoint = read_checkpoint()
    checkpoint.setdefault("tasks", {})
    write_checkpoint(checkpoint)

    copies = AssetCopies()
    copies.start()
    last_signature = None
    last_copy_error = None
    try:
        set_status("monitoring asset copies", "assets", "running")
        while True:
            signature, snapshot_paths = copies.current()
            if signature != last_signature:
                if process_snapshot(
                    copies, signature, snapshot_paths, args.tool, checkpoint):
                    last_signature = signature
            current_copy_error = "; ".join(copies.errors) or None
            if current_copy_error != last_copy_error and current_copy_error:
                set_status(
                    "asset copy error: " + current_copy_error,
                    "assets", "failed")
            last_copy_error = current_copy_error
            time.sleep(0.5)
    except KeyboardInterrupt:
        set_status("stopped", "assets", "stopped")
        return 0
    finally:
        copies.stop()


if __name__ == "__main__":
    raise SystemExit(main())
