"""On-disk queue of reports waiting to be delivered.

Each report is one JSON file named so that a plain sort gives oldest-first
order. Writes go through a temp file + rename so a crash or power cut never
leaves a half-written report behind. The queue is bounded: when it is full
the oldest reports are dropped, because recent posture matters more than old.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .private_file import write_json

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class QueuedReport:
    path: Path
    payload: dict[str, Any]


class Outbox:
    def __init__(self, directory: Path, max_items: int = 200) -> None:
        if max_items < 1:
            raise ValueError("max_items must be at least 1")
        self.directory = directory
        self.max_items = max_items
        self._sequence = 0

    @contextmanager
    def exclusive(self) -> Iterator[bool]:
        """Protect collection, eviction, delivery and state updates across scheduler runs."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.directory / ".agent.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EDEADLK):
                    raise
                yield False
                return
            yield True
        finally:
            os.close(fd)

    def metrics(self, peak: int) -> dict[str, int]:
        stats = self.directory / "metrics.json"
        try:
            prior = int(json.loads(stats.read_text(encoding="utf-8"))["high_water"])
        except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
            prior = 0
        files = self._files()
        high = max(peak, prior, len(files))
        if high != prior:
            write_json(stats, {"high_water": high})
        age = max(0, int(time.time() - files[0].lstat().st_mtime)) if files else 0
        return {"high_water": high, "oldest_seconds": age}

    def _files(self) -> list[Path]:
        if not self.directory.exists():
            return []
        return sorted(self.directory.glob("report-*.json"))

    def __len__(self) -> int:
        return len(self._files())

    def enqueue(self, report: dict[str, Any]) -> int:
        """Store a report. Returns how many old reports were dropped to make room."""
        self._sequence += 1
        name = f"report-{time.time_ns():020d}-{self._sequence:04d}-{uuid.uuid4().hex}.json"
        write_json(self.directory / name, report)
        return self._trim()

    def _trim(self) -> int:
        files = self._files()
        excess = len(files) - self.max_items
        for path in files[: max(excess, 0)]:
            path.unlink(missing_ok=True)
        if excess > 0:
            log.warning("queue full: dropped %d oldest report(s)", excess)
        return max(excess, 0)

    def pending(self) -> list[QueuedReport]:
        return list(self.iter_pending())

    def iter_pending(self) -> Iterator[QueuedReport]:
        """Reports oldest first. Keep files on transient I/O errors."""
        for path in self._files():
            try:
                if path.is_symlink() or not path.is_file():
                    log.warning("skipping non-regular queue entry %s", path.name)
                    continue
                if path.stat().st_size > 4 * 1024 * 1024:
                    log.warning("skipping oversized queue entry %s", path.name)
                    continue
                payload = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(payload, dict) or not isinstance(payload.get("report_id"), str):
                    raise ValueError("invalid report envelope")
                yield QueuedReport(path, payload)
            except OSError as exc:
                log.warning("retaining unreadable report %s: %s", path.name, exc)
            except (ValueError, RecursionError) as exc:
                log.warning("discarding corrupt queued report %s: %s", path.name, exc)
                path.unlink(missing_ok=True)

    def remove(self, item: QueuedReport) -> None:
        item.path.unlink(missing_ok=True)
