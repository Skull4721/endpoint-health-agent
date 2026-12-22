"""Page the inventory by primary key, rank compact keys, hydrate only visible rows."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from threading import Lock

from sqlalchemy import select
from sqlalchemy.orm import Session

from .fleet import DeviceRow, FleetSummary, classify, sort_key, summarise
from .models import Device, Report
from .policy import Evaluation, Policy, _age_days, evaluate

BATCH = 64


@dataclass(frozen=True)
class Score:
    start: datetime
    end: datetime | None
    failures: Evaluation


def _score(policy: Policy, payload: dict, now: datetime) -> Score:
    # Only two rules depend on wall time. Recheck at the first possible
    # transition, including future timestamps becoming valid. Never cache reasons.
    deadlines = []
    for rule in policy.rules:
        if rule.type not in ("av_signature_age", "patch_age"):
            continue
        check, field = (
            ("antivirus", "signature_updated_at")
            if rule.type == "av_signature_age"
            else ("patches", "last_installed_at")
        )
        data = (payload["checks"].get(check) or {}).get("data") or {}
        age = _age_days(data.get(field), now)
        if age is None:
            continue
        days = -age if age < 0 else rule.parsed_params.max_days - age
        if 0 <= days <= 3650000:
            try:
                deadlines.append(now + timedelta(days=days))
            except OverflowError:
                continue

    failures = [replace(r, reason="", fix="") for r in evaluate(policy, payload, now).failing]
    return Score(now, min(deadlines, default=None), Evaluation(failures))


class FleetCache:
    """One bounded cache per loaded policy. Report UUIDs are immutable."""

    def __init__(self) -> None:
        self._scores: OrderedDict[str, Score] = OrderedDict()
        self._lock = Lock()

    def get(self, key: str, now: datetime) -> Evaluation | None:
        with self._lock:
            score = self._scores.get(key)
            if score and score.start <= now and (score.end is None or now < score.end):
                self._scores.move_to_end(key)
                return score.failures
        return None

    def put(self, key: str, score: Score) -> None:
        with self._lock:
            self._scores[key] = score
            if len(self._scores) > 20000:
                self._scores.popitem(last=False)


def _batches(session: Session, policy: Policy, current: datetime, cache: FleetCache) -> Iterator[DeviceRow]:
    after = ""
    while True:
        batch = session.execute(
            select(Device.id, Device.hostname, Device.last_collected_at, Report.id, Report.report_uuid)
            .outerjoin(Report, Report.id == Device.latest_report_id)
            .where(Device.revoked_at.is_(None), Device.id > after)
            .order_by(Device.id)
            .limit(BATCH)
        ).all()
        if not batch:
            return
        known = {key: cache.get(key, current) for *_, key in batch if key}
        missing = [rid for _, _, _, rid, key in batch if key and known[key] is None]
        if missing:
            for key, payload in session.execute(
                select(Report.report_uuid, Report.payload).where(Report.id.in_(missing))
            ):
                score = _score(policy, payload, current)
                cache.put(key, score)
                known[key] = score.failures
        for device_id, host, collected, _, key in batch:
            result = known.get(key)
            status = classify(collected, result, current, policy.stale_after_hours)
            yield DeviceRow(device_id, host, "", None, None, collected, status, result)
        after = batch[-1][0]
        if len(batch) < BATCH:
            return


@dataclass
class Inventory:
    summary: FleetSummary
    ids: list[str]


def inventory(
    session: Session,
    policy: Policy,
    current: datetime,
    cache: FleetCache,
    *,
    q: str = "",
    states: set[str] | None = None,
) -> Inventory:
    needle = q.strip().lower()
    ranking = []

    def scan() -> Iterator[DeviceRow]:
        for row in _batches(session, policy, current, cache):
            if (not states or row.state in states) and needle in row.hostname.lower():
                ranking.append((sort_key(row), row.device_id))
            yield row

    summary = summarise(scan())
    ranking.sort()
    return Inventory(summary, [device_id for _, device_id in ranking])


def hydrate(session: Session, policy: Policy, current: datetime, ids: list[str]) -> Iterator[DeviceRow]:
    for start in range(0, len(ids), BATCH):
        page = ids[start : start + BATCH]
        rows = {}
        for device, payload in session.execute(
            select(Device, Report.payload)
            .outerjoin(Report, Report.id == Device.latest_report_id)
            .where(Device.id.in_(page), Device.revoked_at.is_(None))
        ):
            result = evaluate(policy, payload, current) if payload else None
            status = classify(device.last_collected_at, result, current, policy.stale_after_hours)
            rows[device.id] = DeviceRow(
                device.id,
                device.hostname,
                device.os_family,
                device.os_name,
                device.last_seen_at,
                device.last_collected_at,
                status,
                result,
            )
        for device_id in page:
            if device_id in rows:
                yield rows[device_id]
