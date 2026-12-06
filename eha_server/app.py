"""Application factory."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from eha_agent.timeutil import utcnow

from . import __version__
from .api import router as api_router
from .db import Database, init_db
from .deps import AppState
from .policy import load_policy
from .services import ServiceError
from .settings import Settings
from .web import router as web_router

STRICT_CSP = "default-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"


def create_app(settings: Settings | None = None, clock: Callable[[], datetime] = utcnow) -> FastAPI:
    settings = settings or Settings.from_env()
    policy = load_policy(settings.policy_path.read_text(encoding="utf-8"))
    database = Database(settings.database_url)
    init_db(database.engine)

    app = FastAPI(
        title="Endpoint Health Server",
        version=__version__,
        description="Device enrollment, health report ingest and compliance evaluation.",
    )
    app.state.eha = AppState(settings=settings, db=database, policy=policy, clock=clock)

    @app.exception_handler(ServiceError)
    async def _service_error(_: Request, exc: ServiceError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):  # noqa: ANN001, ANN202
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            # The API docs page loads Swagger UI from a CDN; everything else is same-origin only.
            response.headers.setdefault("Content-Security-Policy", STRICT_CSP)
        if request.url.path.startswith(("/api/", "/devices/")) or request.url.path == "/":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(api_router)
    app.include_router(web_router)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    return app
