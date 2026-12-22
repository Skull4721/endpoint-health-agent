"""Fleet-level views built from devices + their latest evaluation (pure functions)."""

from __future__ import annotations

import csv
import io
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from .policy import Evaluation, RuleResult, Severity


class DeviceState(StrEnum):
    COMPLIANT = "compliant"
    NONCOMPLIANT = "noncompliant"
    STALE = "stale"
    PENDING = "pending"  # enrolled, no report yet


@dataclass(frozen=True)
class DeviceRow:
    device_id: str
    hostname: str
    os_family: str
    os_name: str | None
    last_seen_at: datetime | None
    last_collected_at: datetime | None
    state: DeviceState
    evaluation: Evaluation | None

    @property
    def failing(self) -> list[RuleResult]:
        return self.evaluation.failing if self.evaluation else []

    @property
    def worst_severity(self) -> Severity | None:
        return self.evaluation.worst_severity if self.evaluation else None

    @property
    def warning_count(self) -> int:
        return len(self.evaluation.warnings) if self.evaluation else 0


def classify(
    last_collected_at: datetime | None,
    evaluation: Evaluation | None,
    now: datetime,
    stale_after_hours: float,
) -> DeviceState:
    """Staleness is judged on when the newest data was collected, not when it arrived.

    A laptop that flushes a week-old queue still has a stale picture of its health
    unless it also sends a fresh report (the agent always does).
    """
    if last_collected_at is None or evaluation is None:
        return DeviceState.PENDING
    if now - last_collected_at > timedelta(hours=stale_after_hours):
        return DeviceState.STALE
    return DeviceState.COMPLIANT if evaluation.compliant else DeviceState.NONCOMPLIANT


_STATE_ORDER = {DeviceState.STALE: 1, DeviceState.NONCOMPLIANT: 0, DeviceState.PENDING: 2, DeviceState.COMPLIANT: 3}


def sort_rows(rows: Iterable[DeviceRow]) -> list[DeviceRow]:
    """Most urgent first: non-compliant by worst severity, then stale, pending, compliant."""

    return sorted(rows, key=sort_key)


def sort_key(row: DeviceRow) -> tuple[int, int, int, str]:
    severity = row.worst_severity.rank if row.worst_severity else 0
    return (_STATE_ORDER[row.state], -severity, -len(row.failing), row.hostname.lower())


@dataclass(frozen=True)
class FleetSummary:
    total: int
    counts: dict[DeviceState, int]
    top_failing_rules: list[tuple[str, str, Severity, int]]


def summarise(rows: Iterable[DeviceRow], limit: int = 6) -> FleetSummary:
    counts: Counter[DeviceState] = Counter()
    rule_counter: Counter[tuple[str, str, Severity]] = Counter()
    for row in rows:
        counts[row.state] += 1
        if row.state is DeviceState.NONCOMPLIANT:
            for result in row.failing:
                rule_counter[(result.rule_id, result.title, result.severity)] += 1
    top = sorted(rule_counter.items(), key=lambda item: (-item[0][2].rank, -item[1], item[0][0]))
    return FleetSummary(
        total=sum(counts.values()),
        counts={state: counts.get(state, 0) for state in DeviceState},
        top_failing_rules=[(rid, title, sev, n) for (rid, title, sev), n in top[:limit]],
    )


# ------------------------------------------------------------------ CSV export

CSV_COLUMNS = [
    "hostname",
    "device_id",
    "os",
    "state",
    "last_data_utc",
    "rule_id",
    "severity",
    "reason",
]


def _csv_safe(value: object) -> str:
    """Stop spreadsheet formula injection: hostnames and reasons come from devices."""
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
        return "'" + text
    return text


def noncompliance_csv(rows: Iterable[DeviceRow], stale_after_hours: float) -> str:
    """One line per failing rule per device, plus one line per stale device."""
    return "".join(csv_chunks(sort_rows(rows), stale_after_hours))


def csv_chunks(rows: Iterable[DeviceRow], stale_after_hours: float) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    yield buffer.getvalue()
    for row in rows:
        buffer.seek(0)
        buffer.truncate()
        base = [
            row.hostname,
            row.device_id,
            row.os_name or row.os_family,
            row.state.value,
            row.last_collected_at.strftime("%Y-%m-%d %H:%M") if row.last_collected_at else "",
        ]
        if row.state is DeviceState.STALE:
            reason = f"no report for more than {stale_after_hours:g} hours"
            writer.writerow([_csv_safe(v) for v in [*base, "stale-device", "high", reason]])
        if row.state in (DeviceState.NONCOMPLIANT, DeviceState.STALE):
            for result in row.failing:
                writer.writerow([_csv_safe(v) for v in [*base, result.rule_id, result.severity.value, result.reason]])
        if buffer.tell():
            yield buffer.getvalue()


# -------------------------------------------------------------------- charts


@dataclass(frozen=True)
class Sparkline:
    points: str  # SVG polyline "x,y x,y"
    latest: float | None
    minimum: float | None
    maximum: float | None


def sparkline(
    values: Sequence[float | None],
    width: int = 240,
    height: int = 48,
    pad: int = 4,
    floor: float | None = None,
    ceiling: float | None = None,
) -> Sparkline:
    """Scale a series into SVG coordinates. Gaps (None) are skipped."""
    present = [(i, v) for i, v in enumerate(values) if v is not None]
    if not present:
        return Sparkline("", None, None, None)
    numbers = [v for _, v in present]
    low = min(numbers) if floor is None else min(floor, min(numbers))
    high = max(numbers) if ceiling is None else max(ceiling, max(numbers))
    span = (high - low) or 1.0
    steps = max(len(values) - 1, 1)
    if len(present) == 1:
        # One report so far: draw a flat line so the chart is not empty.
        y = pad + (height - 2 * pad) * (1 - (numbers[0] - low) / span)
        return Sparkline(f"{pad:.1f},{y:.1f} {width - pad:.1f},{y:.1f}", numbers[0], numbers[0], numbers[0])
    coords = []
    for index, value in present:
        x = pad + (width - 2 * pad) * (index / steps)
        y = pad + (height - 2 * pad) * (1 - (value - low) / span)
        coords.append(f"{x:.1f},{y:.1f}")
    return Sparkline(" ".join(coords), numbers[-1], min(numbers), max(numbers))
