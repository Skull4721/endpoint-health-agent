"""Delivers queued reports, with exponential backoff when the server is unreachable.

Two layers of backoff:

* within one run, a failed send is retried a few times with short jittered
  waits (covers a server restart or a brief network blip);
* across runs, the number of consecutive failed runs is saved next to the queue,
  and later scheduled runs skip sending until the backoff window has passed.
  They still collect and queue a fresh report, so no data is lost while the
  server is down; the queue bound limits disk use.
"""

from __future__ import annotations

import json
import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

from .outbox import Outbox
from .private_file import write_json
from .timeutil import isoformat, parse_datetime
from .transport import Response, TransportError

log = logging.getLogger(__name__)

REPORTS_PATH = "/api/v1/reports"
PERMANENT_REJECTIONS = {400, 413, 422}
AUTH_FAILURES = {401, 403}


class Transport(Protocol):
    def post(self, path: str, payload: dict, token: str | None = None) -> Response: ...


def compute_backoff(
    failures: int,
    base: float,
    cap: float,
    rand: Callable[[], float] = random.random,
) -> float:
    """Exponential backoff with "equal jitter": between half and all of base * 2^(n-1), capped."""
    if failures <= 0:
        return 0.0
    ceiling = min(base, cap)
    for _ in range(failures - 1):
        if ceiling >= cap or ceiling <= 0:
            break
        ceiling = min(cap, ceiling * 2)
    return ceiling / 2 + rand() * ceiling / 2


@dataclass
class BackoffState:
    failures: int = 0
    next_attempt_at: datetime | None = None

    @classmethod
    def load(cls, path: Path) -> BackoffState:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return cls()
            return cls(max(0, int(raw.get("failures", 0))), parse_datetime(raw.get("next_attempt_at")))
        except (OSError, ValueError, TypeError, OverflowError, RecursionError):
            return cls()

    def save(self, path: Path) -> None:
        write_json(path, {"failures": self.failures, "next_attempt_at": isoformat(self.next_attempt_at)})


@dataclass
class FlushResult:
    sent: int = 0
    duplicates: int = 0
    rejected: int = 0
    conflicts: int = 0
    remaining: int = 0
    skipped_until: datetime | None = None
    error: str | None = None
    auth_failed: bool = False
    rejections: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None and self.skipped_until is None and not self.rejected and not self.remaining


@dataclass
class Sender:
    outbox: Outbox
    transport: Transport
    token: str
    state_path: Path
    backoff_base: float = 900.0
    backoff_cap: float = 6 * 3600.0
    attempts_per_run: int = 3
    retry_delay: float = 2.0
    sleep: Callable[[float], None] = time.sleep
    rand: Callable[[], float] = random.random

    def flush(self, now: datetime, force: bool = False) -> FlushResult:
        state = BackoffState.load(self.state_path)
        result = FlushResult()
        if not force and state.next_attempt_at and now < state.next_attempt_at:
            result.skipped_until = state.next_attempt_at
            result.remaining = len(self.outbox)
            return result

        for item in self.outbox.iter_pending():
            try:
                response = self._post_with_retry(item.payload)
            except TransportError as exc:
                result.error = f"server unreachable: {exc}"
                break
            if response.status == 202 and response.body.get("status") == "accepted":
                self.outbox.remove(item)
                result.sent += 1
            elif response.status == 409 and response.body.get("detail") == "report already received":
                # The server already has this report_id: an earlier attempt got
                # through but the response was lost. Safe to drop.
                self.outbox.remove(item)
                result.duplicates += 1
            elif response.status == 409:
                # Keep disputed data for investigation without blocking the next report.
                result.conflicts += 1
                log.error("report identity conflict retained in %s", item.path.name)
                continue
            elif response.status in PERMANENT_REJECTIONS:
                # Retrying an invalid report will never succeed; drop it, keep the reason.
                self.outbox.remove(item)
                result.rejected += 1
                result.rejections.append(f"{response.status}: report rejected")
            elif response.status in AUTH_FAILURES:
                result.auth_failed = True
                result.error = "device token rejected (revoked or wrong); re-enroll this device"
                break
            else:
                result.error = f"server error {response.status}"
                break

        result.remaining = len(self.outbox)
        if result.error:
            state.failures += 1
            delay = compute_backoff(state.failures, self.backoff_base, self.backoff_cap, self.rand)
            state.next_attempt_at = now + timedelta(seconds=delay)
            log.warning("%s; next attempt after %s", result.error, isoformat(state.next_attempt_at))
        else:
            state = BackoffState()
        if result.conflicts and not result.error:
            result.error = "conflicting reports retained for investigation"
        state.save(self.state_path)
        return result

    def __post_init__(self) -> None:
        if self.attempts_per_run < 1:
            raise ValueError("attempts_per_run must be at least 1")

    def _post_with_retry(self, payload: dict) -> Response:
        """Retry network errors, 5xx and 429 a few times; return any other response at once."""
        for attempt in range(1, self.attempts_per_run + 1):
            final = attempt == self.attempts_per_run
            try:
                response = self.transport.post(REPORTS_PATH, payload, token=self.token)
            except TransportError:
                if final:
                    raise
            else:
                retryable = response.status >= 500 or response.status == 429
                if not retryable or final:
                    return response
            self.sleep(compute_backoff(attempt, self.retry_delay, 30.0, self.rand))
        raise RuntimeError("unreachable")  # pragma: no cover
