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

from task_store import (
    append_task_event,
    compact_task_checkpoint,
    flush_task_events,
    read_task_checkpoint,
)
from tooling import run_tool
from worker_pool import (
    run_parallel_tools,
    run_workers,
    set_current_command,
)


ROOT = Path(__file__).resolve().parent
ASSET_DIR = ROOT / "assets"
STATUS_DIR = ROOT / "output" / ".status"
OUT_DIR = ROOT / "reports" / datetime.now().strftime("%Y%m%d") / "vulnassess"
COPY_DIR = STATUS_DIR / "vulnassess_asset_copies"
RESULTS_DIR = OUT_DIR / "results"
CHECKPOINT_FILE = STATUS_DIR / "vulnassess.checkpoint.json"
CHECKPOINT_EVENTS_FILE = STATUS_DIR / "vulnassess.checkpoint.jsonl"
LHFG_CHECKPOINT_FILE = STATUS_DIR / "lhfg.checkpoint.json"
LHFG_CHECKPOINT_EVENTS_FILE = STATUS_DIR / "lhfg.checkpoint.jsonl"
LHFG_CHECKPOINT_PUBLISHED_FILE = STATUS_DIR / "lhfg.checkpoint.published"
RECON_CHECKPOINT_FILE = STATUS_DIR / "recon.checkpoint.json"
RECON_CHECKPOINT_EVENTS_FILE = STATUS_DIR / "recon.checkpoint.jsonl"
WORKFLOW_FILE = STATUS_DIR / "workflow.json"
POLL_SECONDS = 10
PLATFORM_HOSTS = ("hackerone.com", "bugcrowd.com")
TECHNIQUES = ("nmap", "nuclei", "katana", "ffuf", "nikto")
WORDLIST_CANDIDATES = (
    Path("/usr/share/wordlists/dirb/common.txt"),
    Path("/usr/share/dirb/wordlists/common.txt"),
    Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
)
TOOL_ACTIVITIES = {
    "nmap": "scanning ports and services on",
    "nuclei": "running vulnerability templates against",
    "katana": "crawling",
    "ffuf": "discovering web content on",
    "nikto": "checking web servers on",
}
STATUS_LOCK = threading.RLock()
CHECKPOINT_LOCK = threading.RLock()
RECON_CHECKPOINT_LOCK = threading.Lock()
_recon_nmap_cache = {
    "initialized": False,
    "signature": None,
    "tasks": {},
}


def _atomic_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, default=str),
                         encoding="utf-8")
    temporary.replace(path)


def set_status(task, subtask=None, status=None):
    with STATUS_LOCK:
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
    with CHECKPOINT_LOCK:
        try:
            return read_task_checkpoint(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE)
        except (OSError, json.JSONDecodeError):
            return {}


def read_lhfg_tasks():
    try:
        value = read_task_checkpoint(
            LHFG_CHECKPOINT_FILE, LHFG_CHECKPOINT_EVENTS_FILE)
    except FileNotFoundError:
        return {}, None
    except (OSError, json.JSONDecodeError) as error:
        return {}, f"cannot read LHFG checkpoint: {error}"
    tasks = value.get("tasks") if isinstance(value, dict) else None
    if not isinstance(tasks, dict):
        return {}, "LHFG checkpoint has an invalid task list"
    return tasks, None


def _read_recon_nmap_tasks():
    paths = (RECON_CHECKPOINT_FILE, RECON_CHECKPOINT_EVENTS_FILE)
    try:
        signature = tuple(
            (stat.st_mtime_ns, stat.st_size) if (stat := _stat_or_none(path))
            else None
            for path in paths
        )
    except OSError as error:
        set_status(f"cannot inspect Recon nmap checkpoint: {error}",
                   "nmap", "failed")
        return {}

    with RECON_CHECKPOINT_LOCK:
        if (_recon_nmap_cache["initialized"]
                and _recon_nmap_cache["signature"] == signature):
            return _recon_nmap_cache["tasks"]
        try:
            checkpoint = read_task_checkpoint(*paths)
        except (OSError, json.JSONDecodeError) as error:
            set_status(f"cannot read Recon nmap checkpoint: {error}",
                       "nmap", "failed")
            tasks = {}
        else:
            records = {
                key: value for key, value in checkpoint.items()
                if isinstance(key, str) and key.startswith("nmap|")
                and isinstance(value, dict)
            }
            journal_tasks = checkpoint.get("tasks", {})
            if isinstance(journal_tasks, dict):
                records.update({
                    key: value for key, value in journal_tasks.items()
                    if isinstance(key, str) and key.startswith("nmap|")
                    and isinstance(value, dict)
                })
            tasks = {
                key.split("|", 1)[1].lower(): value
                for key, value in records.items()
            }
        _recon_nmap_cache.update({
            "initialized": True,
            "signature": signature,
            "tasks": tasks,
        })
        return tasks


def _stat_or_none(path):
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def _recon_nmap_state():
    try:
        workflow = json.loads(WORKFLOW_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        workflow = None
    except (OSError, json.JSONDecodeError) as error:
        set_status(f"cannot read workflow state while checking Recon nmap: {error}",
                   "nmap", "failed")
        workflow = None
    if workflow is not None and not isinstance(workflow, dict):
        set_status("workflow state is not an object while checking Recon nmap",
                   "nmap", "failed")
        workflow = None

    if workflow is None:
        stage_active = None
    else:
        stages = workflow.get("stages", {})
        recon = stages.get("recon", {}) if isinstance(stages, dict) else {}
        stage_status = recon.get("status") if isinstance(recon, dict) else None
        if stage_status in ("killed", "stopped", "failed", "done", "queued"):
            stage_active = False
        else:
            stage_active = True
        subtasks = workflow.get("subtasks", {})
        nmap = (subtasks.get("recon/nmap", {})
                if isinstance(subtasks, dict) else {})
        if (isinstance(nmap, dict)
                and nmap.get("status") in (
                    "stopped", "failed", "interrupted; resumable")):
            stage_active = False

    active_targets = set()
    for command_file in STATUS_DIR.glob(
            "recon.current_command.nmap.*.json"):
        try:
            command = json.loads(command_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, json.JSONDecodeError) as error:
            set_status(f"cannot inspect Recon nmap command state: {error}",
                       "nmap", "failed")
            continue
        command_targets = (
            command.get("targets", []) if isinstance(command, dict) else [])
        if (isinstance(command, dict)
                and command.get("status") == "running"
                and isinstance(command_targets, list)):
            active_targets.update(
                str(target).lower() for target in command_targets)
    return stage_active, active_targets


def lhfg_checkpoint_signature():
    signature = []
    for path in (LHFG_CHECKPOINT_FILE, LHFG_CHECKPOINT_PUBLISHED_FILE):
        try:
            stat = path.stat()
            signature.append((stat.st_mtime_ns, stat.st_size))
        except FileNotFoundError:
            signature.append(None)
        except OSError as error:
            signature.append(("error", str(error)))
    return tuple(signature)


def write_checkpoint(value):
    compact_task_checkpoint(
        CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, value, CHECKPOINT_LOCK)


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
        _activity_message(tool, "running",
                          [target for _, target in pending]),
        tool, "running")
    set_current_command(command)
    run_file = output_file.with_suffix(".run.json")
    details = {
        "command": command,
        "status": "running",
        "tool": tool,
        "targets": [target["identifier"] for _, target in pending],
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
        "targets": [target["identifier"] for _, target in pending],
        "target_file": str(target_file),
        "output_file": str(output_file),
        "updated_at": datetime.now().isoformat(),
    })
    _atomic_json(run_file, details)
    for key, target in pending:
        append_task_event(
            CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint, key, {
                "fingerprint": target["fingerprint"],
                "status": state,
                "output": str(output_file),
                "updated_at": datetime.now().isoformat(),
            }, CHECKPOINT_LOCK)
    targets = [target for _, target in pending]
    message = _activity_message(tool, state, targets)
    if state == "failed":
        reason = details.get("error") or details.get("stderr")
        if not reason:
            reason = f"exit code {details.get('exit_code', 'unknown')}"
        message += "; " + str(reason).strip().replace("\n", " ")[:300]
    set_status(message, tool, state)
    return state, output_file


def _run_batch(tool, targets, tasks, checkpoint, target_value,
               make_command, timeout=900, extension=".jsonl"):
    pending = [
        (_task_key(tool, target), target)
        for target in _pending_targets(tool, targets, tasks)
    ]
    if not pending:
        return None
    groups = {}
    for key, target in pending:
        value = target_value(target)
        if value:
            groups.setdefault(value, []).append((key, target))
    if not groups:
        return None
    input_dir = RESULTS_DIR / "inputs"
    output_dir = RESULTS_DIR / tool
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    jobs = []
    for value, entries in groups.items():
        digest = hashlib.sha256(
            json.dumps([(key, target["fingerprint"])
                        for key, target in entries],
                       sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        jobs.append((
            value,
            entries,
            input_dir / f"{tool}-{digest}.txt",
            output_dir / f"{tool}-{digest}{extension}",
        ))

    def run_job(job, _worker_id):
        value, entries, target_file, output_file = job
        target_file.write_text(value + "\n", encoding="utf-8")
        command = make_command(target_file, output_file)
        return _run_command(
            tool, command, output_file, target_file,
            entries, tasks, checkpoint, timeout)

    run_workers(
        "vulnassess", tool, jobs, run_job,
        target_label=lambda job: job[0],
    )
    flush_task_events(CHECKPOINT_EVENTS_FILE)


def _lhfg_discovered_targets(targets, lhfg_tasks):
    discovered = []
    for target in targets:
        if target["kind"] != "wildcard":
            continue
        entry = lhfg_tasks.get(_task_key("subfinder", target), {})
        if (not isinstance(entry, dict)
                or entry.get("fingerprint") != target["fingerprint"]
                or entry.get("status") != "done"):
            continue
        names = entry.get("targets", [])
        if not isinstance(names, list):
            continue
        for name in names:
            host = _hostname(str(name))
            if not host or not host.endswith("." + target["host"]):
                continue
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
    return list({target["key"]: target for target in discovered}.values())


def _live_http_targets(targets, tasks):
    live = []
    seen = set()
    output_records = {}
    for target in targets:
        entry = tasks.get(_task_key("httpx", target), {})
        if (not isinstance(entry, dict)
                or entry.get("fingerprint") != target["fingerprint"]
                or entry.get("status") != "done"
                or not entry.get("output")):
            continue
        output_name = entry["output"]
        if not isinstance(output_name, str):
            continue
        if output_name not in output_records:
            output = Path(output_name)
            try:
                lines = output.read_text(
                    encoding="utf-8", errors="replace").splitlines()
            except OSError as error:
                set_status(
                    f"cannot read LHFG httpx result {output.name}: {error}",
                    "assets", "failed")
                output_records[output_name] = None
            else:
                records = []
                for line in lines:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                output_records[output_name] = records
        records = output_records[output_name]
        if records is None:
            continue
        for record in records:
            if not isinstance(record, dict):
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
    pending = [
        (_task_key(tool, target), target)
        for target in _pending_targets(tool, targets, tasks)
    ]
    groups = {}
    for key, target in pending:
        groups.setdefault(target["live_url"], []).append((key, target))
    if not groups:
        return
    input_dir = RESULTS_DIR / "inputs"
    output_dir = RESULTS_DIR / tool
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    jobs = []
    for live_url, entries in groups.items():
        digest = hashlib.sha256(
            json.dumps([(key, target["fingerprint"])
                        for key, target in entries],
                       sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        jobs.append((
            live_url,
            entries,
            input_dir / f"{tool}-{digest}.txt",
            output_dir / f"{tool}-{digest}{extension}",
        ))

    def run_job(job, _worker_id):
        live_url, entries, target_file, output_file = job
        target_file.write_text(live_url + "\n", encoding="utf-8")
        command = command_builder(entries[0][1], output_file)
        _run_command(
            tool, command, output_file, target_file,
            entries, tasks, checkpoint, timeout)

    run_workers(
        "vulnassess", tool, jobs, run_job,
        target_label=lambda job: job[0],
    )
    flush_task_events(CHECKPOINT_EVENTS_FILE)


def _recon_nmap_candidates(targets, tasks, checkpoint):
    recon_tasks = _read_recon_nmap_tasks()
    stage_active, active_targets = _recon_nmap_state()
    candidates = []
    deferred = 0
    reused = 0
    for target in targets:
        key = _task_key("nmap", target)
        previous = tasks.get(key, {})
        if (previous.get("fingerprint") == target["fingerprint"]
                and previous.get("status") == "done"):
            continue
        identifier = target["identifier"]
        recon_key = identifier.lower()
        recon_entry = recon_tasks.get(recon_key, {})
        if (recon_key in active_targets
                or (recon_entry.get("status") == "running"
                    and stage_active is not False)):
            deferred += 1
            continue
        if recon_entry.get("status") == "done":
            append_task_event(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint, key, {
                    "fingerprint": target["fingerprint"],
                    "status": "done",
                    "output": recon_entry.get("output", ""),
                    "source_stage": "recon",
                    "source_task": f"nmap|{identifier}",
                    "updated_at": datetime.now().isoformat(),
                }, CHECKPOINT_LOCK)
            reused += 1
            continue
        candidates.append(target)

    if reused:
        flush_task_events(CHECKPOINT_EVENTS_FILE)
        set_status(
            f"nmap: reused {reused} completed Recon scan(s); "
            "skipping duplicate scans",
            "nmap", "done",
        )
    if deferred:
        set_status(
            f"nmap: waiting for {deferred} Recon scan(s); "
            "other assessment tools continue",
            "nmap", "waiting",
        )
    return candidates, deferred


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


def process_snapshot(snapshot_paths, selected_tool, checkpoint):
    targets, asset_errors = targets_from_copies(snapshot_paths)
    lhfg_tasks, lhfg_error = read_lhfg_tasks()
    if lhfg_error:
        print(f"[vulnassess] {lhfg_error}", flush=True)
    for error in asset_errors:
        print(f"[vulnassess] asset input error: {error}", flush=True)
    if not targets:
        _write_targets(targets)
        task = ("asset input errors: " + "; ".join(asset_errors)
                if asset_errors else "waiting for ready_to_scan in-scope web assets")
        if lhfg_error:
            task += "; " + lhfg_error
        set_status(task, "assets",
                   "failed" if asset_errors or lhfg_error else "idle")
        return True

    tasks = checkpoint.setdefault("tasks", {})
    wildcard_targets = _lhfg_discovered_targets(targets, lhfg_tasks)
    scan_targets = [target for target in targets
                    if target["kind"] != "wildcard"] + wildcard_targets
    _write_targets(targets + wildcard_targets)
    web_targets = [target for target in scan_targets
                   if target["kind"] in ("url", "domain", "subdomain")]
    host_targets = [target for target in scan_targets
                    if target["kind"] in ("domain", "subdomain")]
    selected = TECHNIQUES if selected_tool is None else (selected_tool,)
    builders = {
        "nmap": (
            lambda source, output: [
                "nmap", "-Pn", "-sV", "-oX", str(output), "-iL", str(source),
            ],
            lambda target: target["host"],
        ),
        "nuclei": (
            lambda source, output: [
                "nuclei", "-l", str(source), "-silent",
                "-severity", "medium,low,info,unknown", "-jsonl",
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
    tool_jobs = []
    tool_failures = {}
    nmap_deferred = 0
    for tool in selected:
        if tool in builders:
            builder, target_value = builders[tool]
            candidates = host_targets if tool == "nmap" else web_targets
            if tool == "nmap":
                candidates, nmap_deferred = _recon_nmap_candidates(
                    candidates, tasks, checkpoint)
            if candidates:
                tool_jobs.append((
                    tool,
                    lambda name=tool, values=candidates, command=builder,
                           value_for=target_value:
                    _run_batch(
                        name, values, tasks, checkpoint, value_for, command,
                        timeout=1200 if name == "nmap" else 900,
                        extension=".xml" if name == "nmap" else ".jsonl",
                    ),
                ))

    live_targets = []
    if any(tool in selected for tool in ("ffuf", "nikto")):
        live_targets = [
            target for target in _live_http_targets(web_targets, lhfg_tasks)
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
                    tool_failures["ffuf"] = RuntimeError(
                        "required wordlist missing")
                    continue

                def ffuf_command(target, output):
                    return [
                        "ffuf", "-u", target["live_url"].rstrip("/") + "/FUZZ",
                        "-w", str(wordlist), "-noninteractive", "-of", "json",
                        "-o", str(output),
                    ]

                if live_targets:
                    tool_jobs.append((
                        tool,
                        lambda name=tool, values=live_targets,
                               command=ffuf_command:
                        _run_per_target(
                            name, values, tasks, checkpoint, command,
                            timeout=900, extension=".json"),
                    ))
            elif tool == "nikto":
                if live_targets:
                    tool_jobs.append((
                        tool,
                        lambda name=tool, values=live_targets:
                        _run_per_target(
                            name, values, tasks, checkpoint,
                            lambda target, output: [
                                "nikto", "-host", target["live_url"],
                                "-output", str(output), "-Format", "json",
                            ],
                            timeout=1200, extension=".json"),
                    ))

    tool_failures.update(run_parallel_tools(tool_jobs, stage="vulnassess"))
    for tool, error in tool_failures.items():
        set_status(f"{tool}: tool queue failed: {error}", tool, "failed")

    task = f"monitoring {len(targets)} ready assets"
    if lhfg_error:
        task += "; " + lhfg_error
    if asset_errors:
        task += "; asset input errors: " + "; ".join(asset_errors)
    if tool_failures:
        task += f"; {len(tool_failures)} tool queue(s) failed"
    if nmap_deferred:
        task += f"; {nmap_deferred} nmap target(s) await Recon"
    if (any(tool in selected for tool in ("ffuf", "nikto"))
            and not live_targets):
        task += "; waiting for live HTTP targets from LHFG"
    set_status(task, "assets",
               "failed" if asset_errors or lhfg_error or tool_failures
               else "idle")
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

    copies = AssetCopies()
    copies.start()
    last_signature = None
    last_copy_error = None
    try:
        set_status("monitoring asset copies", "assets", "running")
        while True:
            asset_signature, snapshot_paths = copies.current()
            signature = (
                asset_signature,
                lhfg_checkpoint_signature(),
            )
            if signature != last_signature:
                process_snapshot(snapshot_paths, args.tool, checkpoint)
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
        flush_task_events(CHECKPOINT_EVENTS_FILE)


if __name__ == "__main__":
    raise SystemExit(main())
