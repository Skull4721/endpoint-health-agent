"""FastAPI dependencies for settings, sessions, authorization and bounded request bodies."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime

from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session

from .access import Access
from .db import Database
from .inventory import FleetCache
from .models import Device
from .policy import Policy
from .security import bearer_token
from .services import authenticate_device
from .settings import Settings

ENROLL_BODY_LIMIT = 4 * 1024


@dataclass
class AppState:
    settings: Settings
    db: Database
    policy: Policy
    clock: Callable[[], datetime]
    access: Access
    cache: FleetCache = field(default_factory=FleetCache)


def state(request: Request) -> AppState:
    return request.app.state.eha


def get_session(app: AppState = Depends(state)) -> Iterator[Session]:
    yield from app.db.session()


def now(app: AppState = Depends(state)) -> datetime:
    return app.clock()


_basic = HTTPBasic(auto_error=False, realm="endpoint-health")


def require_admin(
    request: Request,
    credentials: HTTPBasicCredentials | None = Depends(_basic),
    app: AppState = Depends(state),
) -> str:
    if not app.access.users and not app.settings.admin_password:
        raise HTTPException(503, "admin access is disabled: set ADMIN_PASSWORD")
    if credentials is None or not app.access.matches(credentials.username, credentials.password):
        challenge = {"WWW-Authenticate": 'Basic realm="endpoint-health"'}
        raise HTTPException(401, "authentication required", headers=challenge)
    request.state.actor = credentials.username
    return credentials.username


def require_device(request: Request, app: AppState = Depends(state)) -> Device:
    # Release the connection before waiting for a streaming request body.
    # The write transaction rechecks the token and revocation state.
    with app.db.sessions() as session:
        device = authenticate_device(session, bearer_token(request.headers.get("authorization")))
        request.state.device_id = device.id
        return device


def require_admin_write(
    username: str = Depends(require_admin), x_eha_admin: str | None = Header(default=None, alias="X-EHA-Admin")
) -> str:
    # A simple browser form cannot add this header. Keep credentialed cross-origin writes disabled.
    if x_eha_admin != "1":
        raise HTTPException(403, "admin writes require X-EHA-Admin: 1")
    return username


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
        if len(received) + len(chunk) > limit:
            raise HTTPException(413, f"payload larger than {limit} bytes")
        received.extend(chunk)
    return bytes(received)


async def admin_code_body(request: Request, _: str = Depends(require_admin_write)) -> bytes:
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "expected application/json")
    return await _read_limited(request, ENROLL_BODY_LIMIT)


async def report_body(request: Request, app: AppState = Depends(state)) -> bytes:
    return await _read_limited(request, app.settings.max_report_bytes)


async def enroll_body(request: Request) -> bytes:
    return await _read_limited(request, ENROLL_BODY_LIMIT)
