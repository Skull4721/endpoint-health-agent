"""On-disk queue of reports waiting to be delivered.

Each report is one JSON file named so that a plain sort gives oldest-first
order. Writes go through a temp file + rename so a crash or power cut never
leaves a half-written report behind. The queue is bounded: when it is full
the oldest reports are dropped, because recent posture matters more than old.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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

    def _files(self) -> list[Path]:
        if not self.directory.exists():
            return []
        return sorted(self.directory.glob("report-*.json"))

    def __len__(self) -> int:
        return len(self._files())

    def enqueue(self, report: dict[str, Any]) -> int:
        """Store a report. Returns how many old reports were dropped to make room."""
        self.directory.mkdir(parents=True, exist_ok=True)
        self._sequence += 1
        name = f"report-{time.time_ns():020d}-{self._sequence:04d}-{report['report_id']}.json"
        final = self.directory / name
        tmp = self.directory / f".{name}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, separators=(",", ":"))
        tmp.replace(final)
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
        """Reports oldest first. Unreadable files are removed rather than retried forever."""
        items = []
        for path in self._files():
            try:
                items.append(QueuedReport(path, json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("discarding corrupt queued report %s: %s", path.name, exc)
                path.unlink(missing_ok=True)
        return items

    def remove(self, item: QueuedReport) -> None:
        item.path.unlink(missing_ok=True)
