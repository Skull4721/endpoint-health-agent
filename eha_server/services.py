"""Database operations: enrollment, authentication, ingest, revocation."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, delete, func, literal, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Device, EnrollmentCode, Report, RetiredReport, UTCDateTime
from .schemas import EnrollIn, ReportIn
from .security import hash_secret, new_device_token, new_enrollment_code, normalise_code


class ServiceError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# ------------------------------------------------------------------ enrollment


def create_enrollment_code(
    session: Session, now: datetime, ttl_hours: int, label: str | None = None
) -> tuple[str, EnrollmentCode]:
    """Create a one-time code. The plain code is returned once and never stored."""
    code = new_enrollment_code()
    row = EnrollmentCode(
        code_hash=hash_secret(code),
        label=label,
        created_at=now,
        expires_at=now + timedelta(hours=ttl_hours),
    )
    session.add(row)
    session.commit()
    return code, row


def enroll_device(session: Session, request: EnrollIn, now: datetime) -> tuple[Device, str]:
    code_hash = hash_secret(normalise_code(request.enrollment_code))
    code = session.scalar(select(EnrollmentCode).where(EnrollmentCode.code_hash == code_hash))
    # One message for every failure so the endpoint cannot be used to probe codes.
    invalid = ServiceError(403, "enrollment code is invalid, expired or already used")
    if code is None or code.used_at is not None or code.expires_at <= now:
        raise invalid

    device_id = str(uuid.uuid4())
    # Claim the code with a conditional UPDATE so two agents racing with the
    # same code cannot both succeed.
    claimed = session.execute(
        update(EnrollmentCode)
        .where(EnrollmentCode.id == code.id, EnrollmentCode.used_at.is_(None))
        .values(used_at=now, device_id=device_id)
    )
    if claimed.rowcount != 1:
        session.rollback()
        raise invalid

    token = new_device_token()
    device = Device(
        id=device_id,
        hostname=request.hostname,
        os_family=request.os_family,
        token_hash=hash_secret(token),
        enrolled_at=now,
    )
    session.add(device)
    session.commit()
    return device, token


def authenticate_device(session: Session, token: str | None) -> Device:
    if not token:
        raise ServiceError(401, "missing device token")
    device = session.scalar(select(Device).where(Device.token_hash == hash_secret(token)))
    if device is None or device.revoked_at is not None:
        raise ServiceError(401, "invalid or revoked device token")
    return device


def revoke_device(session: Session, device_id: str, now: datetime) -> Device:
    session.execute(
        update(Device)
        .where(Device.id == device_id, Device.revoked_at.is_(None))
        .values(revoked_at=now)
        .execution_options(synchronize_session=False)
    )
    device = session.get(Device, device_id, populate_existing=True)
    if device is None:
        session.rollback()
        raise ServiceError(404, "device not found")
    session.commit()
    return device


# ---------------------------------------------------------------------- ingest


def _key_metrics(payload: dict[str, Any]) -> dict[str, float | None]:
    checks = payload["checks"]

    def data(name: str) -> dict[str, Any] | None:
        check = checks.get(name)
        return check.get("data") if check else None

    cpu = data("cpu_memory")
    disks = data("disks")
    av = data("antivirus")
    return {
        "cpu_percent": cpu["cpu_percent"] if cpu else None,
        "memory_percent": cpu["memory_percent"] if cpu else None,
        "min_disk_free_percent": min((v["free_percent"] for v in disks["volumes"]), default=None) if disks else None,
        "av_signature_age_days": av.get("signature_age_days") if av else None,
    }


def ingest_report(
    session: Session,
    device: Device,
    report: ReportIn,
    received_at: datetime,
    max_age_hours: int,
    max_skew_minutes: int,
) -> Report:
    if report.os_family != device.os_family:
        raise ServiceError(422, f"report os_family '{report.os_family}' does not match enrolled device")
    collected_at = report.collected_at
    if collected_at > received_at + timedelta(minutes=max_skew_minutes):
        raise ServiceError(422, "collected_at is in the future; check the device clock")
    if collected_at < received_at - timedelta(hours=max_age_hours):
        raise ServiceError(422, f"report is older than {max_age_hours} hours")

    device_id, token_hash = device.id, device.token_hash
    report_uuid = str(report.report_id)
    payload = report.model_dump(mode="json")
    # Get the device write lock first, including on SQLite. Do not use the
    # detached authentication snapshot for any decision about current state.
    active = session.execute(
        update(Device)
        .where(Device.id == device_id, Device.token_hash == token_hash, Device.revoked_at.is_(None))
        .values(
            last_seen_at=case(
                (
                    or_(Device.last_seen_at.is_(None), Device.last_seen_at < received_at),
                    literal(received_at, type_=UTCDateTime()),
                ),
                else_=Device.last_seen_at,
            )
        )
        .execution_options(synchronize_session=False)
    )
    if active.rowcount != 1:
        session.rollback()
        raise ServiceError(401, "invalid or revoked device token")
    row = Report(
        device_id=device_id,
        report_uuid=report_uuid,
        collected_at=collected_at,
        received_at=received_at,
        payload=payload,
        **_key_metrics(payload),
    )
    session.add(row)
    try:
        session.flush()
        # Check AFTER insert so a concurrent prune cannot open a replay window.
        if session.get(RetiredReport, report_uuid) is not None:
            session.rollback()
            raise ServiceError(409, "report identity conflict")
    except IntegrityError as exc:
        session.rollback()
        existing = session.scalar(select(Report).where(Report.report_uuid == report_uuid))
        if existing is None:
            raise
        if existing.device_id != device_id or existing.payload != payload:
            raise ServiceError(409, "report identity conflict") from exc
        raise ServiceError(409, "report already received") from exc

    os_data = (payload["checks"].get("os") or {}).get("data")
    session.execute(
        update(Device)
        .where(
            Device.id == device_id, or_(Device.last_collected_at.is_(None), Device.last_collected_at <= collected_at)
        )
        .values(
            last_collected_at=collected_at,
            latest_report_id=row.id,
            hostname=report.hostname,
            os_name=os_data["name"] if os_data else None,
        )
        .execution_options(synchronize_session=False)
    )
    session.commit()
    if device in session:
        session.expire(device)
    return row


def prune_reports(session: Session, cutoff: datetime, *, apply: bool = False) -> int:
    """Commit bounded batches. An interrupted cleanup can be safely resumed."""
    old = (
        Report.collected_at < cutoff,
        ~select(Device.id).where(Device.id == Report.device_id, Device.latest_report_id == Report.id).exists(),
    )
    if not apply:
        return session.scalar(select(func.count()).select_from(Report).where(*old)) or 0
    removed = 0
    while True:
        if session.get_bind().dialect.name == "sqlite":
            session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        batch = session.execute(
            select(Report.id, Report.report_uuid)
            .where(*old)
            .order_by(Report.collected_at, Report.id)
            .limit(500)
            .with_for_update(skip_locked=True)
        ).all()
        if not batch:
            session.commit()
            return removed
        session.add_all(RetiredReport(report_uuid=row.report_uuid) for row in batch)
        session.execute(delete(Report).where(Report.id.in_([row.id for row in batch])))
        session.commit()
        removed += len(batch)
