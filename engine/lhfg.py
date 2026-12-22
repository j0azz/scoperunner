#!/usr/bin/env python3
"""Continuously scan ready, in-scope assets with low-hanging-fruit tools."""

import argparse
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from tooling import run_tool
from task_store import (
    append_task_event,
    compact_task_checkpoint,
    flush_task_events,
    read_task_checkpoint,
)
from worker_pool import (
    run_parallel_tools,
    run_workers,
    set_current_command,
)


ROOT = Path(__file__).resolve().parent
ASSET_DIR = ROOT / "assets"
STATUS_DIR = ROOT / "output" / ".status"
OUT_DIR = ROOT / "output" / "lhfg"
COPY_DIR = OUT_DIR / "asset_copies"
RESULTS_DIR = OUT_DIR / "results"
CHECKPOINT_FILE = STATUS_DIR / "lhfg.checkpoint.json"
CHECKPOINT_EVENTS_FILE = STATUS_DIR / "lhfg.checkpoint.jsonl"
CHECKPOINT_PUBLISHED_FILE = STATUS_DIR / "lhfg.checkpoint.published"
RECON_CHECKPOINT_FILE = STATUS_DIR / "recon.checkpoint.json"
RECON_CHECKPOINT_EVENTS_FILE = STATUS_DIR / "recon.checkpoint.jsonl"
RECON_SUBFINDER_OUTPUT_DIR = ROOT / "output" / "subfinder"
WORKFLOW_FILE = STATUS_DIR / "workflow.json"
POLL_SECONDS = 10
PLATFORM_HOSTS = ("hackerone.com", "bugcrowd.com")
TOOLS = ("httpx", "dnsx", "nuclei")
TOOL_ACTIVITIES = {
    "subfinder": "enumerating subdomains for",
    "httpx": "probing HTTP services on",
    "dnsx": "resolving DNS for",
    "nuclei": "running vulnerability templates against",
}
STATUS_LOCK = threading.RLock()
CHECKPOINT_LOCK = threading.RLock()
RECON_CHECKPOINT_LOCK = threading.Lock()
PUBLISH_LOCK = threading.Lock()
_recon_checkpoint_cache = {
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
        (STATUS_DIR / "lhfg.status").write_text(task, encoding="utf-8")
        if subtask:
            path = STATUS_DIR / "lhfg.subtasks.json"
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


def _read_recon_tasks():
    paths = (RECON_CHECKPOINT_FILE, RECON_CHECKPOINT_EVENTS_FILE)
    try:
        signature = tuple(
            (stat.st_mtime_ns, stat.st_size) if (stat := _stat_or_none(path))
            else None
            for path in paths
        )
    except OSError as error:
        set_status(f"cannot inspect Recon checkpoint: {error}",
                   "recon", "failed")
        return {}

    with RECON_CHECKPOINT_LOCK:
        if (_recon_checkpoint_cache["initialized"]
                and _recon_checkpoint_cache["signature"] == signature):
            return _recon_checkpoint_cache["tasks"]
        try:
            checkpoint = read_task_checkpoint(*paths)
        except (OSError, json.JSONDecodeError) as error:
            set_status(f"cannot read Recon checkpoint: {error}",
                       "recon", "failed")
            tasks = {}
        else:
            tasks = {
                key: value for key, value in checkpoint.items()
                if isinstance(key, str) and key.startswith("subfinder|")
                and isinstance(value, dict)
            }
            journal_tasks = checkpoint.get("tasks", {})
            if isinstance(journal_tasks, dict):
                tasks.update({
                    key: value for key, value in journal_tasks.items()
                    if isinstance(key, str) and key.startswith("subfinder|")
                    and isinstance(value, dict)
                })
        _recon_checkpoint_cache.update({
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


def _recon_subfinder_names(target, entry):
    if entry.get("status") != "done":
        return None
    output_name = entry.get("output")
    if not isinstance(output_name, str) or not output_name:
        return None
    output = Path(output_name)
    try:
        content = output.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if content.lstrip().startswith(("[ERROR:", "[TIMEOUT", "[EXCEPTION:")):
        return None
    return sorted({
        host for line in content.splitlines()
        if (host := _hostname(line.strip()))
        and host.endswith("." + target["host"])
    })


def _wildcard_domain_target(target):
    host = target["host"]
    fallback = dict(target)
    fallback.update({
        "key": hashlib.sha256(
            f"{target['key']}:base-domain".encode("utf-8")
        ).hexdigest(),
        "fingerprint": hashlib.sha256(
            f"{target['fingerprint']}:base-domain".encode("utf-8")
        ).hexdigest(),
        "identifier": host,
        "kind": "domain",
        "web_url": f"https://{host}/",
        "scan_target": host,
    })
    return fallback


def _known_wildcard_targets(targets, tasks):
    discovered = []
    for target in targets:
        if target["kind"] != "wildcard":
            continue
        entry = tasks.get(_task_key("subfinder", target), {})
        if (entry.get("fingerprint") != target["fingerprint"]
                or entry.get("status") != "done"):
            continue
        if entry.get("fallback_domain"):
            discovered.append(_wildcard_domain_target(target))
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


def _recon_subfinder_running(entry, identifier):
    try:
        workflow = json.loads(WORKFLOW_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        workflow = None
    except (OSError, json.JSONDecodeError) as error:
        set_status(f"cannot read workflow state while checking Recon: {error}",
                   "recon", "failed")
        return True
    if workflow is not None and not isinstance(workflow, dict):
        set_status("workflow state is not an object while checking Recon",
                   "recon", "failed")
        return True

    if workflow is not None:
        stages = workflow.get("stages", {})
        recon = stages.get("recon", {}) if isinstance(stages, dict) else {}
        stage_status = recon.get("status") if isinstance(recon, dict) else None
        if stage_status in ("killed", "stopped", "failed", "done", "queued"):
            return False
        subtasks = workflow.get("subtasks", {})
        subfinder = (subtasks.get("recon/subfinder", {})
                     if isinstance(subtasks, dict) else {})
        subtask_status = (
            subfinder.get("status") if isinstance(subfinder, dict) else None)
        if subtask_status in (
                "stopped", "failed", "interrupted; resumable"):
            return False

    for command_file in STATUS_DIR.glob(
            "recon.current_command.subfinder.*.json"):
        try:
            command = json.loads(command_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, json.JSONDecodeError) as error:
            set_status(
                f"cannot inspect Recon subfinder command state: {error}",
                "recon", "failed",
            )
            return True
        command_targets = (
            command.get("targets", []) if isinstance(command, dict) else [])
        if (isinstance(command, dict)
                and command.get("status") == "running"
                and isinstance(command_targets, list)
                and identifier in command_targets):
            return True
    return entry.get("status") == "running"


def write_checkpoint(value):
    compact_task_checkpoint(
        CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, value, CHECKPOINT_LOCK)


def _publish_checkpoint():
    with PUBLISH_LOCK:
        STATUS_DIR.mkdir(parents=True, exist_ok=True)
        temporary = CHECKPOINT_PUBLISHED_FILE.with_suffix(".tmp")
        temporary.write_text(datetime.now().isoformat(), encoding="utf-8")
        temporary.replace(CHECKPOINT_PUBLISHED_FILE)


class AssetCopies:
    """Private atomic snapshots keep each stage out of Radar's live files."""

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
            target=refresh_loop, name="lhfg-asset-copies", daemon=True)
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
            signature = tuple(sorted(self._digests.items()))
            return signature, paths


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
        raw_host = identifier
        if "://" in raw_host or "/" in raw_host or "@" in raw_host:
            return None
        host = _hostname(raw_host)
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
        key = _task_key(tool, target)
        previous = tasks.get(key, {})
        if previous.get("fingerprint") == target["fingerprint"]:
            continue
        pending.append((key, target))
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
    return f"{shown}" + (f", +{remaining} more" if remaining > 0 else "")


def _activity_message(tool, status, targets):
    activity = TOOL_ACTIVITIES.get(tool, "processing")
    return f"{tool}: {status}; {activity} {_target_summary(targets)}"


def _run_command(tool, command, output_file, target_file, pending, tasks,
                 checkpoint, timeout):
    targets = [target for _, target in pending]
    set_status(_activity_message(tool, "running", targets), tool, "running")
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
    message = _activity_message(tool, state, targets)
    if state == "failed":
        reason = details.get("error") or details.get("stderr")
        if not reason:
            reason = f"exit code {details.get('exit_code', 'unknown')}"
        message += "; " + str(reason).strip().replace("\n", " ")[:300]
    set_status(message, tool, state)
    return state, details


def _run_batch(tool, targets, tasks, checkpoint, target_value, make_command,
               timeout=900):
    pending = _pending_targets(tool, targets, tasks)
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
        task_digest = hashlib.sha256(
            json.dumps([(key, target["fingerprint"])
                        for key, target in entries],
                       sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        target_file = input_dir / f"{tool}-{task_digest}.txt"
        output_file = output_dir / f"{tool}-{task_digest}.txt"
        jobs.append((value, entries, target_file, output_file))

    def run_job(job, _worker_id):
        value, entries, target_file, output_file = job
        target_file.write_text(value + "\n", encoding="utf-8")
        command = make_command(target_file, output_file)
        return _run_command(
            tool, command, output_file, target_file, entries,
            tasks, checkpoint, timeout)

    run_workers(
        "lhfg", tool, jobs, run_job,
        target_label=lambda job: job[0],
    )
    flush_task_events(CHECKPOINT_EVENTS_FILE)
    _publish_checkpoint()


def _run_lhfg_tools(selected, scan_targets, tasks, checkpoint):
    tool_specs = {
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
        "nuclei": (
            lambda source, output: [
                "nuclei", "-l", str(source), "-silent",
                "-severity", "critical,high", "-jsonl",
                "-o", str(output),
            ],
            lambda target: target["web_url"],
        ),
    }
    jobs = []
    for tool in selected:
        builder, target_value = tool_specs[tool]
        candidates = (
            [target for target in scan_targets
             if target["kind"] in ("domain", "subdomain")]
            if tool == "dnsx" else scan_targets
        )
        if not candidates:
            continue
        jobs.append((
            tool,
            lambda name=tool, values=candidates, command=builder,
                   value_for=target_value:
            _run_batch(
                name, values, tasks, checkpoint, value_for, command,
                timeout=900 if name == "nuclei" else 600,
            ),
        ))
    failures = run_parallel_tools(jobs, stage="lhfg")
    for tool, error in failures.items():
        set_status(f"{tool}: tool queue failed: {error}", tool, "failed")
    return failures


def _wildcard_targets(targets, tasks, checkpoint, copies, source_signature):
    pending = []
    deferred_targets = {}
    imported = False
    recon_tasks = _read_recon_tasks()
    for target in targets:
        if target["kind"] != "wildcard":
            continue
        key = _task_key("subfinder", target)
        previous = tasks.get(key, {})
        if (previous.get("fingerprint") == target["fingerprint"]
                and previous.get("status") == "done"):
            continue

        recon_key = f"subfinder|{target['identifier']}"
        recon_entry = recon_tasks.get(recon_key, {})
        if _recon_subfinder_running(recon_entry, target["identifier"]):
            deferred_targets[target["key"]] = target
            set_status(
                f"Recon is enumerating {target['identifier']}; "
                f"testing base domain {target['host']} now",
                "subfinder", "waiting",
            )
            continue
        if recon_entry:
            names = _recon_subfinder_names(target, recon_entry)
            recon_output = recon_entry.get("output", "")
            if names is None and recon_entry.get("status") == "done":
                append_task_event(
                    CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint,
                    key, {
                        "fingerprint": target["fingerprint"],
                        "status": "done",
                        "targets": [],
                        "output": recon_output,
                        "source_stage": "recon",
                        "source_task": recon_key,
                        "fallback_domain": True,
                        "updated_at": datetime.now().isoformat(),
                    }, CHECKPOINT_LOCK)
                set_status(
                    f"Recon enumeration completed; testing "
                    f"{target['host']} with LHFG tools",
                    "subfinder", "done",
                )
                imported = True
                deferred_targets[target["key"]] = target
                continue
        else:
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_",
                               target["identifier"])
            recon_output = str(
                RECON_SUBFINDER_OUTPUT_DIR / f"{safe_name}.txt")
            try:
                output_age = (
                    time.time_ns() - Path(recon_output).stat().st_mtime_ns)
            except FileNotFoundError:
                output_age = None
            except OSError as error:
                set_status(
                    f"cannot inspect Recon subfinder output for "
                    f"{target['identifier']}: {error}",
                    "subfinder", "failed",
                )
                output_age = None
            if (output_age is not None
                    and 0 <= output_age < 2_000_000_000):
                deferred_targets[target["key"]] = target
                set_status(
                    f"Recon is finishing enumeration for "
                    f"{target['identifier']}; testing base domain "
                    f"{target['host']} now",
                    "subfinder", "waiting",
                )
                continue
            names = _recon_subfinder_names(
                target, {"status": "done", "output": recon_output})
        if names is not None:
            append_task_event(
                CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint, key, {
                    "fingerprint": target["fingerprint"],
                    "status": "done",
                    "targets": names,
                    "output": recon_output,
                    "source_stage": "recon",
                    "source_task": recon_key,
                    "updated_at": datetime.now().isoformat(),
                }, CHECKPOINT_LOCK)
            set_status(
                f"subfinder: reused Recon results for "
                f"{target['identifier']}; found {len(names)} subdomain(s)",
                "subfinder", "done",
            )
            imported = True
            continue
        pending.append((key, target))

    def run_subfinder(job, _worker_id):
        key, target = job
        task_digest = hashlib.sha256(
            f"{target['key']}:{target['fingerprint']}".encode("utf-8")
        ).hexdigest()[:16]
        output_dir = RESULTS_DIR / "subfinder"
        output_dir.mkdir(parents=True, exist_ok=True)
        output_file = output_dir / f"subfinder-{task_digest}.txt"
        command = ["subfinder", "-d", target["host"], "-silent", "-all"]
        set_status(
            _activity_message("subfinder", "running", [target]),
            "subfinder", "running")
        set_current_command(command)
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
        try:
            result = run_tool(
                command, capture_output=True, text=True, timeout=900)
            status = "done" if result.returncode == 0 else "failed"
            output_text = result.stdout
            details.update({
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            })
        except FileNotFoundError as error:
            status, output_text = "failed", ""
            details["error"] = str(error)
        except subprocess.TimeoutExpired as error:
            status, output_text = "failed", ""
            details.update({
                "error": "timeout after 900s",
                "stdout": error.stdout,
                "stderr": error.stderr,
            })
        except OSError as error:
            status, output_text = "failed", ""
            details["error"] = str(error)

        names = sorted({
            host for line in output_text.splitlines()
            if (host := _hostname(line.strip()))
            and host.endswith("." + target["host"])
        })
        output_file.write_text(
            "\n".join(names) + ("\n" if names else ""), encoding="utf-8")
        details.update({
            "status": status,
            "updated_at": datetime.now().isoformat(),
        })
        _atomic_json(run_file, details)
        append_task_event(
            CHECKPOINT_FILE, CHECKPOINT_EVENTS_FILE, checkpoint, key, {
                "fingerprint": target["fingerprint"],
                "status": status,
                "targets": names,
                "output": str(output_file),
                "fallback_domain": status == "failed",
                "updated_at": datetime.now().isoformat(),
            }, CHECKPOINT_LOCK)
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
        return status

    if pending:
        run_workers(
            "lhfg", "subfinder", pending, run_subfinder,
            target_label=lambda job: job[1]["identifier"],
        )
    if pending or imported:
        flush_task_events(CHECKPOINT_EVENTS_FILE)
        _publish_checkpoint()
    current_signature, _ = copies.current()
    if current_signature != source_signature:
        set_status("asset copy changed during subdomain enumeration",
                   "assets", "running")
        return None

    discovered = _known_wildcard_targets(targets, tasks)
    discovered_keys = {target["key"] for target in discovered}
    for key, target in deferred_targets.items():
        if key not in discovered_keys:
            discovered.append(_wildcard_domain_target(target))
    return list({target["key"]: target for target in discovered}.values())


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


def _update_flags():
    flags = []
    seen = set()
    nuclei_dir = RESULTS_DIR / "nuclei"
    if nuclei_dir.exists():
        for path in sorted(nuclei_dir.glob("*.txt")):
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as error:
                set_status(f"cannot read {path.name}: {error}", "nuclei", "failed")
                continue
            for line in lines:
                if not line.strip():
                    continue
                try:
                    finding = json.loads(line)
                except json.JSONDecodeError:
                    continue
                info = finding.get("info", {})
                key = (finding.get("template-id"), finding.get("matched-at"))
                if key in seen:
                    continue
                seen.add(key)
                flags.append({
                    "severity": info.get("severity", finding.get("severity", "unknown")),
                    "source": "nuclei",
                    "finding": finding,
                    "confirmed": False,
                })
    _atomic_json(OUT_DIR / "FLAGS.json", flags)
    return len(flags)


def process_snapshot(copy_manager, source_signature, snapshot_paths,
                     selected_tool, checkpoint):
    targets, errors = targets_from_copies(snapshot_paths)
    for error in errors:
        print(f"[lhfg] asset input error: {error}", flush=True)
    if not targets:
        _write_targets(targets)
        task = ("asset input errors: " + "; ".join(errors)
                if errors else "waiting for ready_to_scan in-scope web assets")
        set_status(task, "assets", "failed" if errors else "idle")
        return True

    tasks = checkpoint.setdefault("tasks", {})
    selected = (TOOLS if selected_tool is None else (selected_tool,))
    base_targets = [
        target for target in targets if target["kind"] != "wildcard"
    ]
    known_wildcards = _known_wildcard_targets(targets, tasks)
    initial_scan_targets = list({
        target["key"]: target
        for target in base_targets + known_wildcards
    }.values())
    _write_targets(targets + initial_scan_targets)
    tool_failures = {}

    if selected_tool == "subfinder":
        wildcard_targets = _wildcard_targets(
            targets, tasks, checkpoint, copy_manager, source_signature)
        if wildcard_targets is None:
            return False
    else:
        with ThreadPoolExecutor(max_workers=1) as enum_executor:
            enumeration = enum_executor.submit(
                _wildcard_targets, targets, tasks, checkpoint,
                copy_manager, source_signature,
            )
            tool_failures.update(_run_lhfg_tools(
                selected, initial_scan_targets, tasks, checkpoint))
            try:
                wildcard_targets = enumeration.result()
            except Exception as error:
                set_status(
                    f"subfinder queue failed: {error}; testing base domains",
                    "subfinder", "failed",
                )
                tool_failures["subfinder"] = error
                wildcard_targets = list(known_wildcards)
                known_keys = {target["key"] for target in wildcard_targets}
                for target in targets:
                    if (target["kind"] == "wildcard"
                            and target["key"] not in known_keys):
                        wildcard_targets.append(
                            _wildcard_domain_target(target))

    if wildcard_targets is None:
        return False
    _write_targets(targets + wildcard_targets)
    if selected_tool != "subfinder":
        final_scan_targets = list({
            target["key"]: target
            for target in base_targets + wildcard_targets
        }.values())
        tool_failures.update(_run_lhfg_tools(
            selected, final_scan_targets, tasks, checkpoint))

    finding_count = _update_flags()
    task = f"monitoring {len(targets)} ready assets; {finding_count} findings"
    if errors:
        task += "; asset input errors: " + "; ".join(errors)
    if tool_failures:
        task += f"; {len(tool_failures)} tool queue(s) failed"
    set_status(
        task, "assets",
        "failed" if errors or tool_failures else "idle",
    )
    _publish_checkpoint()
    return True


def main():
    parser = argparse.ArgumentParser(description="Continuous LHFG asset monitor")
    parser.add_argument("scope", nargs="?", help="Accepted for orchestrator compatibility")
    parser.add_argument("--tool", choices=("subfinder",) + TOOLS)
    args = parser.parse_args()

    for directory in (OUT_DIR, COPY_DIR, RESULTS_DIR, STATUS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    checkpoint = read_checkpoint()
    checkpoint.setdefault("tasks", {})
    _publish_checkpoint()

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
        flush_task_events(CHECKPOINT_EVENTS_FILE)


if __name__ == "__main__":
    raise SystemExit(main())
