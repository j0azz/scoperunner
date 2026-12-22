#!/usr/bin/env python3
"""Append-only persistence for large per-target task checkpoints."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path


COMPACT_AT_BYTES = 32 * 1024 * 1024
FLUSH_EVERY_RECORDS = 100
FLUSH_INTERVAL_SECONDS = 1.0
_buffers_lock = threading.Lock()
_buffers = {}


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def read_task_checkpoint(snapshot_path: Path, events_path: Path) -> dict:
    checkpoint = _read_json(snapshot_path, {})
    if not isinstance(checkpoint, dict):
        checkpoint = {}
    tasks = checkpoint.get("tasks")
    if not isinstance(tasks, dict):
        tasks = {}
        checkpoint["tasks"] = tasks
    try:
        with events_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (isinstance(event, dict) and isinstance(event.get("key"), str)
                        and isinstance(event.get("task"), dict)):
                    tasks[event["key"]] = event["task"]
    except FileNotFoundError:
        pass
    return checkpoint


def _buffer_for(path: Path):
    key = str(path.resolve())
    with _buffers_lock:
        if key not in _buffers:
            _buffers[key] = {
                "path": path,
                "lines": [],
                "last_flush": time.monotonic(),
                "size": path.stat().st_size if path.exists() else 0,
                "lock": threading.RLock(),
            }
        return _buffers[key]


def _write_snapshot(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, default=str), encoding="utf-8")
    temporary.replace(path)


def _flush_locked(buffer) -> None:
    if not buffer["lines"]:
        return
    path = buffer["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(buffer["lines"])
    with path.open("a", encoding="utf-8") as stream:
        stream.write(payload)
        stream.flush()
    buffer["size"] += len(payload.encode("utf-8"))
    buffer["lines"].clear()
    buffer["last_flush"] = time.monotonic()


def append_task_event(snapshot_path: Path, events_path: Path,
                      checkpoint: dict, key: str, task: dict,
                      lock: threading.RLock) -> None:
    buffer = _buffer_for(events_path)
    with lock, buffer["lock"]:
        checkpoint.setdefault("tasks", {})[key] = task
        buffer["lines"].append(
            json.dumps({"key": key, "task": task}, default=str) + "\n")
        if (len(buffer["lines"]) >= FLUSH_EVERY_RECORDS
                or time.monotonic() - buffer["last_flush"]
                >= FLUSH_INTERVAL_SECONDS):
            _flush_locked(buffer)
        if buffer["size"] >= COMPACT_AT_BYTES:
            _flush_locked(buffer)
            _write_snapshot(snapshot_path, checkpoint)
            events_path.write_text("", encoding="utf-8")
            buffer["size"] = 0


def flush_task_events(events_path: Path) -> None:
    buffer = _buffer_for(events_path)
    with buffer["lock"]:
        _flush_locked(buffer)


def compact_task_checkpoint(snapshot_path: Path, events_path: Path,
                            checkpoint: dict,
                            lock: threading.RLock) -> None:
    buffer = _buffer_for(events_path)
    with lock, buffer["lock"]:
        _flush_locked(buffer)
        _write_snapshot(snapshot_path, checkpoint)
        events_path.parent.mkdir(parents=True, exist_ok=True)
        events_path.write_text("", encoding="utf-8")
        buffer["size"] = 0
