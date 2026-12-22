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

from .deps import AppState, get_session, now, require_admin, state
from .fleet import DeviceState, classify, sparkline
from .inventory import hydrate, inventory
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
    q: str | None = Query(None, max_length=253),
    page: int = Query(1, ge=1),
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> HTMLResponse:
    states = {state_filter} if state_filter in {s.value for s in DeviceState} else None
    fleet = inventory(session, app.policy, current, app.cache, q=q or "", states=states)
    start = (page - 1) * 100
    visible = list(hydrate(session, app.policy, current, fleet.ids[start : start + 100]))
    summary = fleet.summary
    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "rows": visible,
            "page": page,
            "more": start + 100 < len(fleet.ids),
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
    request.state.device_id = device.id
    history = []
    timeline = []
    latest = None
    reports = session.scalars(
        select(Report)
        .where(Report.device_id == device.id)
        .order_by(Report.collected_at.desc(), Report.id.desc())
        .limit(app.settings.history_points)
        .execution_options(yield_per=8)
    )
    for report in reports:
        if latest is None or report.id == device.latest_report_id:
            latest = report
        history.append(
            (report.min_disk_free_percent, report.memory_percent, report.cpu_percent, report.av_signature_age_days)
        )
        timeline.append(
            {
                "at": report.collected_at,
                "compliant": evaluate(app.policy, report.payload, report.collected_at).compliant,
            }
        )
    history.reverse()
    timeline.reverse()
    evaluation = evaluate(app.policy, latest.payload, current) if latest else None
    device_state = classify(device.last_collected_at, evaluation, current, app.policy.stale_after_hours)
    disk_min = max(
        (
            r.parsed_params.min_percent
            for r in app.policy.rules
            if r.type == "disk_free_percent" and device.os_family in r.applies_to
        ),
        default=0,
    )
    charts = {
        "Lowest disk free (%)": sparkline([r[0] for r in history], floor=0),
        "Memory used (%)": sparkline([r[1] for r in history], floor=0, ceiling=100),
        "CPU (%)": sparkline([r[2] for r in history], floor=0, ceiling=100),
        "AV signature age (days)": sparkline([r[3] for r in history], floor=0),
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
            "history_start": timeline[0]["at"] if timeline else None,
            "disk_min": disk_min,
            "now": current,
            "stale_hours": app.policy.stale_after_hours,
        },
    )
