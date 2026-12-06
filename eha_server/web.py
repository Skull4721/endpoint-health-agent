"""Server-rendered dashboard (read-only)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from .deps import AppState, get_session, load_fleet, now, require_admin, state
from .fleet import DeviceState, classify, sort_rows, sparkline, summarise
from .models import Device, Report
from .policy import Outcome, evaluate

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter(include_in_schema=False)


def ago(value: datetime | None, current: datetime) -> str:
    if value is None:
        return "never"
    seconds = (current - value).total_seconds()
    if seconds < 0:
        return "just now"
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{int(seconds // size)}{unit} ago"
    return "just now"


templates.env.globals["ago"] = ago


@router.get("/", response_class=HTMLResponse)
def overview(
    request: Request,
    state_filter: str | None = Query(None, alias="state"),
    q: str | None = None,
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> HTMLResponse:
    rows = sort_rows(load_fleet(session, app, current))
    summary = summarise(rows)
    visible = rows
    if state_filter in {s.value for s in DeviceState}:
        visible = [r for r in visible if r.state.value == state_filter]
    if q:
        needle = q.strip().lower()
        visible = [r for r in visible if needle in r.hostname.lower()]
    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "rows": visible,
            "summary": summary,
            "state_filter": state_filter,
            "q": q or "",
            "now": current,
            "stale_hours": app.policy.stale_after_hours,
        },
    )


@router.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail(
    request: Request,
    device_id: str,
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> HTMLResponse:
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(404, "device not found")
    history = list(
        reversed(
            session.scalars(
                select(Report)
                .where(Report.device_id == device.id)
                .order_by(Report.collected_at.desc())
                .limit(app.settings.history_points)
            ).all()
        )
    )
    latest = next((r for r in history if r.id == device.latest_report_id), history[-1] if history else None)
    evaluation = evaluate(app.policy, latest.payload, current) if latest else None
    device_state = classify(device.last_collected_at, evaluation, current, app.policy.stale_after_hours)

    # Re-evaluate each historical report against the policy as it was at collection time.
    timeline = [
        {"at": r.collected_at, "compliant": evaluate(app.policy, r.payload, r.collected_at).compliant} for r in history
    ]
    charts = {
        "Lowest disk free (%)": sparkline([r.min_disk_free_percent for r in history], floor=0),
        "Memory used (%)": sparkline([r.memory_percent for r in history], floor=0, ceiling=100),
        "CPU (%)": sparkline([r.cpu_percent for r in history], floor=0, ceiling=100),
        "AV signature age (days)": sparkline([r.av_signature_age_days for r in history], floor=0),
    }
    results = []
    if evaluation:
        order = {Outcome.FAIL: 0, Outcome.UNKNOWN: 1, Outcome.PASS: 2, Outcome.NOT_APPLICABLE: 3}
        results = sorted(evaluation.results, key=lambda r: (order[r.outcome], -r.severity.rank))
    checks: dict[str, Any] = latest.payload["checks"] if latest else {}
    return templates.TemplateResponse(
        request,
        "device.html",
        {
            "device": device,
            "state": device_state,
            "results": results,
            "checks": checks,
            "charts": charts,
            "timeline": timeline,
            "history_start": history[0].collected_at if history else None,
            "now": current,
            "stale_hours": app.policy.stale_after_hours,
        },
    )
