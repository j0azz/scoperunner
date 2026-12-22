#!/usr/bin/env python3
"""Shared bounded target-worker scheduling and dashboard status."""

from __future__ import annotations

import json
import queue
import shlex
import threading
import time
from concurrent.futures import (
    FIRST_COMPLETED,
    ThreadPoolExecutor,
    as_completed,
    wait,
)
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
STATUS_DIR = ROOT / "output" / ".status"
WORKER_CONFIG_FILE = Path(
    __import__("os").environ.get(
        "BOUNTYFLOW_WORKER_CONFIG",
        str(STATUS_DIR / "worker_config.json"),
    )
)
WORKER_COUNTS = (10, 20, 50)
MAX_WORKERS = max(WORKER_COUNTS)
_config_lock = threading.Lock()
_config_cache = {"checked": 0.0, "signature": None, "value": {}}
_worker_context = threading.local()
_status_registry_lock = threading.Lock()
_status_registry = {}


def _read_json(path: Path, default):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value
    except FileNotFoundError:
        return default


def load_worker_config() -> dict:
    try:
        stat = WORKER_CONFIG_FILE.stat()
        signature = (stat.st_mtime_ns, stat.st_size)
    except FileNotFoundError:
        signature = None
    except OSError:
        signature = None
    now = time.monotonic()
    with _config_lock:
        if (now - _config_cache["checked"] < 0.2
                and _config_cache["signature"] == signature):
            return _config_cache["value"]
        try:
            value = _read_json(WORKER_CONFIG_FILE, {})
        except (OSError, json.JSONDecodeError):
            value = {}
        if not isinstance(value, dict):
            value = {}
        limits = value.get("limits")
        if not isinstance(limits, dict):
            limits = {}
        _config_cache.update({
            "checked": now,
            "signature": signature,
            "value": limits,
        })
        return limits


def worker_limit(stage: str, tool: str) -> int:
    stage_limits = load_worker_config().get(stage, {})
    if not isinstance(stage_limits, dict):
        return WORKER_COUNTS[0]
    count = stage_limits.get(tool, WORKER_COUNTS[0])
    return count if count in WORKER_COUNTS else WORKER_COUNTS[0]


def set_worker_limit(stage: str, tool: str, count: int) -> None:
    if count not in WORKER_COUNTS:
        raise ValueError(f"worker count must be one of {WORKER_COUNTS}")
    try:
        value = _read_json(WORKER_CONFIG_FILE, {})
    except (OSError, json.JSONDecodeError):
        value = {}
    if not isinstance(value, dict):
        value = {}
    limits = value.setdefault("limits", {})
    if not isinstance(limits, dict):
        limits = {}
        value["limits"] = limits
    stage_limits = limits.setdefault(stage, {})
    if not isinstance(stage_limits, dict):
        stage_limits = {}
        limits[stage] = stage_limits
    stage_limits[tool] = count
    WORKER_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = WORKER_CONFIG_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temporary.replace(WORKER_CONFIG_FILE)
    with _config_lock:
        _config_cache.update({
            "checked": 0.0,
            "signature": None,
            "value": {},
        })


def worker_status(stage: str) -> list[dict]:
    path = STATUS_DIR / f"{stage}.workers.json"
    try:
        value = _read_json(path, {})
    except (OSError, json.JSONDecodeError):
        return []
    workers = value.get("workers", {}) if isinstance(value, dict) else {}
    if isinstance(workers, dict):
        return sorted(
            (entry for entry in workers.values() if isinstance(entry, dict)),
            key=lambda entry: (entry.get("tool", ""), entry.get("worker_id", 0)),
        )
    return []


def current_worker() -> dict | None:
    return getattr(_worker_context, "value", None)


def set_current_command(command) -> None:
    context = current_worker()
    if context:
        context["pool"].update(
            context["tool"], context["worker_id"],
            command=shlex.join([str(part) for part in command]),
        )


class _WorkerStatus:
    def __init__(self, stage: str, tool: str):
        self.stage = stage
        self.tool = tool
        registry_key = (str(STATUS_DIR.absolute()), stage)
        with _status_registry_lock:
            shared = _status_registry.get(registry_key)
            if shared is None:
                path = STATUS_DIR / f"{stage}.workers.json"
                data = _read_json(path, {})
                if not isinstance(data, dict):
                    data = {}
                workers = data.get("workers")
                if not isinstance(workers, dict):
                    workers = {}
                shared = {
                    "path": path,
                    "data": {"stage": stage, "workers": workers},
                    "workers": workers,
                    "lock": threading.RLock(),
                    "last_write": 0.0,
                }
                _status_registry[registry_key] = shared
        self.path = shared["path"]
        self.data = shared["data"]
        self.workers = shared["workers"]
        self.lock = shared["lock"]
        self.shared = shared
        with self.lock:
            for key in [
                key for key, item in self.workers.items()
                if isinstance(item, dict) and item.get("tool") == tool
            ]:
                del self.workers[key]
            self.flush(force=True)

    def update(self, tool: str, worker_id: int, force=False, **fields) -> None:
        key = f"{tool}:{worker_id:02d}"
        with self.lock:
            entry = self.workers.setdefault(key, {
                "tool": tool,
                "worker_id": worker_id,
                "completed": 0,
            })
            previous_status = entry.get("status")
            entry.update(fields)
            entry["tool"] = tool
            entry["worker_id"] = worker_id
            entry["updated_at"] = datetime.now().isoformat()
            if fields.get("status") in ("done", "failed") and previous_status == "running":
                entry["completed"] = entry.get("completed", 0) + 1
            self.flush(force=force)

    def flush(self, force=False) -> None:
        with self.lock:
            now = time.monotonic()
            if not force and now - self.shared["last_write"] < 0.35:
                return
            self.data["updated_at"] = datetime.now().isoformat()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(self.data, indent=2, default=str), encoding="utf-8")
            temporary.replace(self.path)
            self.shared["last_write"] = now


def _target_label(item) -> str:
    if isinstance(item, dict):
        for key in ("identifier", "raw", "target", "host", "live_url"):
            value = item.get(key)
            if value:
                return str(value)
    if isinstance(item, (tuple, list)) and item:
        return _target_label(item[-1])
    return str(item)


def run_workers(stage: str, tool: str, items, worker_fn,
                target_label=_target_label):
    """Process a target queue with a live-configurable cap of 10, 20, or 50."""
    if hasattr(items, "__len__") and len(items) == 0:
        return

    pending = queue.Queue(maxsize=MAX_WORKERS * 2)
    sentinel = object()
    producer_done = threading.Event()
    status = _WorkerStatus(stage, tool)
    failures = []
    failures_lock = threading.Lock()

    def produce_items():
        try:
            for item in items:
                pending.put(item)
        except Exception as error:
            with failures_lock:
                failures.append(error)
        finally:
            for _ in range(MAX_WORKERS):
                pending.put(sentinel)
            producer_done.set()

    def worker_loop(worker_id: int):
        while True:
            if worker_id > worker_limit(stage, tool):
                if producer_done.is_set():
                    return
                time.sleep(0.15)
                continue
            try:
                item = pending.get(timeout=0.15)
            except queue.Empty:
                if producer_done.is_set():
                    return
                continue
            if item is sentinel:
                pending.task_done()
                return

            context = {
                "pool": status,
                "stage": stage,
                "tool": tool,
                "worker_id": worker_id,
            }
            _worker_context.value = context
            try:
                status.update(
                    tool, worker_id,
                    status="running",
                    target=target_label(item),
                    task=f"{tool}: processing target",
                    command="",
                    error="",
                )
                result = worker_fn(item, worker_id)
                result_status = (
                    result[0] if isinstance(result, tuple) and result
                    else result if isinstance(result, str) else "done"
                )
                failed = result_status == "failed"
                status.update(
                    tool, worker_id,
                    status="failed" if failed else "done",
                    task=(f"{tool}: target failed" if failed
                          else f"{tool}: target complete"),
                )
            except Exception as error:
                try:
                    status.update(
                        tool, worker_id, force=True,
                        status="failed",
                        task=f"{tool}: worker failed",
                        error=str(error),
                    )
                except Exception as status_error:
                    with failures_lock:
                        failures.append(status_error)
                with failures_lock:
                    failures.append(error)
            finally:
                _worker_context.value = None
                pending.task_done()

    producer = threading.Thread(
        target=produce_items, name=f"{stage}-{tool}-producer", daemon=True)
    producer.start()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = set()
        next_worker_id = 1
        while True:
            desired_workers = worker_limit(stage, tool)
            while next_worker_id <= desired_workers:
                futures.add(executor.submit(worker_loop, next_worker_id))
                next_worker_id += 1
            if futures:
                completed, futures = wait(
                    futures, timeout=0.1, return_when=FIRST_COMPLETED)
                for future in completed:
                    future.result()
            elif producer_done.is_set():
                break
            else:
                time.sleep(0.05)
            if producer_done.is_set() and not futures:
                break
    producer.join()

    status.flush(force=True)
    if failures:
        raise RuntimeError(
            f"{len(failures)} {stage}/{tool} worker(s) failed; "
            f"first error: {failures[0]}"
        ) from failures[0]
    return


def run_parallel_tools(jobs):
    """Run independent tool queues together, returning any queue failures."""
    if not jobs:
        return {}
    failures = {}
    with ThreadPoolExecutor(max_workers=len(jobs)) as executor:
        futures = {
            executor.submit(run): tool
            for tool, run in jobs
        }
        for future in as_completed(futures):
            tool = futures[future]
            try:
                future.result()
            except Exception as error:
                failures[tool] = error
    return failures
