"""JSON API: enrollment, report ingest, admin operations and CSV export."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .deps import AppState, enroll_body, get_session, load_fleet, now, report_body, require_admin, require_device, state
from .fleet import noncompliance_csv, sort_rows
from .models import Device
from .policy import evaluate
from .schemas import EnrollIn, EnrollmentCodeIn, EnrollmentCodeOut, EnrollOut, IngestOut, ReportIn
from .services import create_enrollment_code, enroll_device, ingest_report, revoke_device

router = APIRouter(prefix="/api/v1")


def _validation_error(exc: ValidationError) -> HTTPException:
    # include_input=False: never echo submitted values (could be large or sensitive).
    errors = exc.errors(include_input=False, include_url=False, include_context=False)[:20]
    return HTTPException(422, errors)


@router.post("/enroll", status_code=201, response_model=EnrollOut)
def enroll(
    body: bytes = Depends(enroll_body),
    session: Session = Depends(get_session),
    current: datetime = Depends(now),
) -> EnrollOut:
    try:
        request = EnrollIn.model_validate_json(body)
    except ValidationError as exc:
        raise _validation_error(exc) from exc
    device, token = enroll_device(session, request, current)
    return EnrollOut(device_id=device.id, device_token=token)


@router.post("/reports", status_code=202, response_model=IngestOut)
def ingest(
    device: Device = Depends(require_device),
    body: bytes = Depends(report_body),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> IngestOut:
    try:
        report = ReportIn.model_validate_json(body)
    except ValidationError as exc:
        raise _validation_error(exc) from exc
    row = ingest_report(
        session,
        device,
        report,
        received_at=current,
        max_age_hours=app.settings.max_report_age_hours,
        max_skew_minutes=app.settings.max_clock_skew_minutes,
    )
    evaluation = evaluate(app.policy, row.payload, current)
    return IngestOut(
        status="accepted",
        compliance="compliant" if evaluation.compliant else "noncompliant",
        failing_rules=[r.rule_id for r in evaluation.failing],
    )


@router.post("/admin/enrollment-codes", status_code=201, response_model=EnrollmentCodeOut)
def new_enrollment_code(
    request: EnrollmentCodeIn,
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> EnrollmentCodeOut:
    ttl = request.ttl_hours or app.settings.enrollment_code_ttl_hours
    code, row = create_enrollment_code(session, current, ttl, request.label)
    return EnrollmentCodeOut(code=code, expires_at=row.expires_at, label=row.label)


@router.post("/admin/devices/{device_id}/revoke")
def revoke(
    device_id: str,
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    current: datetime = Depends(now),
) -> dict[str, str]:
    device = revoke_device(session, device_id, current)
    return {"device_id": device.id, "revoked_at": device.revoked_at.isoformat() if device.revoked_at else ""}


@router.get("/devices")
def list_devices(
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> list[dict]:
    return [
        {
            "device_id": row.device_id,
            "hostname": row.hostname,
            "os": row.os_name or row.os_family,
            "state": row.state.value,
            "last_seen_at": row.last_seen_at,
            "last_collected_at": row.last_collected_at,
            "failing_rules": [
                {"rule_id": r.rule_id, "severity": r.severity.value, "reason": r.reason} for r in row.failing
            ],
            "warnings": row.warning_count,
        }
        for row in sort_rows(load_fleet(session, app, current))
    ]


@router.get("/exports/noncompliance.csv")
def export_noncompliance(
    _: str = Depends(require_admin),
    session: Session = Depends(get_session),
    app: AppState = Depends(state),
    current: datetime = Depends(now),
) -> Response:
    content = noncompliance_csv(load_fleet(session, app, current), app.policy.stale_after_hours)
    filename = f"noncompliance-{current:%Y%m%d-%H%M}.csv"
    return Response(
        content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
