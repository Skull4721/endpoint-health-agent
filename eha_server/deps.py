"""FastAPI dependencies: settings, DB session, auth, size-limited bodies, fleet loading."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Database
from .fleet import DeviceRow, classify
from .models import Device, Report
from .policy import Policy, evaluate
from .security import bearer_token, credentials_match
from .services import authenticate_device
from .settings import Settings

ENROLL_BODY_LIMIT = 4 * 1024


@dataclass
class AppState:
    settings: Settings
    db: Database
    policy: Policy
    clock: Callable[[], datetime]


def state(request: Request) -> AppState:
    return request.app.state.eha


def get_session(app: AppState = Depends(state)) -> Iterator[Session]:
    yield from app.db.session()


def now(app: AppState = Depends(state)) -> datetime:
    return app.clock()


_basic = HTTPBasic(auto_error=False, realm="endpoint-health")


def require_admin(
    credentials: HTTPBasicCredentials | None = Depends(_basic),
    app: AppState = Depends(state),
) -> str:
    if not app.settings.admin_password:
        raise HTTPException(503, "admin access is disabled: set ADMIN_PASSWORD")
    if credentials is None or not credentials_match(
        credentials.username, credentials.password, app.settings.admin_username, app.settings.admin_password
    ):
        challenge = {"WWW-Authenticate": 'Basic realm="endpoint-health"'}
        raise HTTPException(401, "authentication required", headers=challenge)
    return credentials.username


def require_device(request: Request, session: Session = Depends(get_session)) -> Device:
    return authenticate_device(session, bearer_token(request.headers.get("authorization")))


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise HTTPException(413, f"payload larger than {limit} bytes")
        except ValueError as exc:
            raise HTTPException(400, "invalid Content-Length") from exc
    # Content-Length can be absent (chunked) or wrong, so count what actually arrives.
    received = bytearray()
    async for chunk in request.stream():
        received.extend(chunk)
        if len(received) > limit:
            raise HTTPException(413, f"payload larger than {limit} bytes")
    return bytes(received)


async def report_body(request: Request, app: AppState = Depends(state)) -> bytes:
    return await _read_limited(request, app.settings.max_report_bytes)


async def enroll_body(request: Request) -> bytes:
    return await _read_limited(request, ENROLL_BODY_LIMIT)


def load_fleet(session: Session, app: AppState, current: datetime) -> list[DeviceRow]:
    devices = session.scalars(select(Device).where(Device.revoked_at.is_(None))).all()
    report_ids = [d.latest_report_id for d in devices if d.latest_report_id is not None]
    payloads: dict[int, dict] = {}
    if report_ids:
        for report_id, payload in session.execute(select(Report.id, Report.payload).where(Report.id.in_(report_ids))):
            payloads[report_id] = payload
    rows = []
    for device in devices:
        payload = payloads.get(device.latest_report_id) if device.latest_report_id else None
        evaluation = evaluate(app.policy, payload, current) if payload else None
        rows.append(
            DeviceRow(
                device_id=device.id,
                hostname=device.hostname,
                os_family=device.os_family,
                os_name=device.os_name,
                last_seen_at=device.last_seen_at,
                last_collected_at=device.last_collected_at,
                state=classify(device.last_collected_at, evaluation, current, app.policy.stale_after_hours),
                evaluation=evaluation,
            )
        )
    return rows
