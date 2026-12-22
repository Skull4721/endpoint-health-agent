"""Server command line: ``python -m eha_server <command>``."""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from sqlalchemy import URL, select
from sqlalchemy.orm import Session

from eha_agent.timeutil import utcnow

from .db import Database, init_db
from .models import Device
from .services import ServiceError, create_enrollment_code, prune_reports, revoke_device
from .settings import Settings

DEMO_PASSWORD = "demo-only-password"  # noqa: S105 - local demo credential, documented as such


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eha-server", description="Endpoint health server")
    sub = parser.add_subparsers(dest="command", required=True)

    account = sub.add_parser("admin-record", help="print a named, salted administrator record")
    account.add_argument("username")
    serve = sub.add_parser("serve", help="run the web server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8112)

    sub.add_parser("init-db", help="create or upgrade tables")
    prune = sub.add_parser("prune", help="preview report retention cleanup")
    prune.add_argument("--days", type=int, default=90)
    prune.add_argument("--apply", action="store_true", help="delete old history, retaining latest observations and IDs")

    code = sub.add_parser("create-code", help="create a one-time enrollment code")
    code.add_argument("--label")
    code.add_argument("--ttl-hours", type=int)

    sub.add_parser("list-devices", help="list enrolled devices")

    revoke = sub.add_parser("revoke", help="revoke a device token")
    revoke.add_argument("device_id")

    demo = sub.add_parser("demo", help="fresh SQLite database + 25 simulated devices + web server")
    demo.add_argument("--port", type=int, default=8112)
    demo.add_argument("--db", default="demo.db")
    demo.add_argument("--no-serve", action="store_true", help="load the demo data and exit")
    return parser


@contextmanager
def _session(settings: Settings) -> Iterator[Session]:
    database = Database(settings.database_url)
    init_db(database.engine)
    try:
        with database.sessions() as session:
            yield session
    finally:
        database.engine.dispose()


def cmd_create_code(settings: Settings, args: argparse.Namespace) -> int:
    with _session(settings) as session:
        code, row = create_enrollment_code(
            session, utcnow(), args.ttl_hours or settings.enrollment_code_ttl_hours, args.label
        )
    print(f"{code}  (expires {row.expires_at:%Y-%m-%d %H:%M} UTC, single use)")
    return 0


def cmd_list_devices(settings: Settings) -> int:
    with _session(settings) as session:
        for device in session.scalars(select(Device).order_by(Device.hostname)):
            status = "revoked" if device.revoked_at else "active"
            seen = f"{device.last_seen_at:%Y-%m-%d %H:%M}" if device.last_seen_at else "never"
            print(f"{device.id}  {device.hostname:<24} {device.os_family:<8} {status:<8} last seen {seen}")
    return 0


def cmd_revoke(settings: Settings, device_id: str) -> int:
    with _session(settings) as session:
        try:
            device = revoke_device(session, device_id, utcnow())
        except ServiceError as exc:
            print(exc.detail, file=sys.stderr)
            return 1
    print(f"revoked {device.hostname} ({device.id})")
    return 0


def _serve(settings: Settings, host: str, port: int) -> None:
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(settings), host=host, port=port, proxy_headers=True, access_log=False)


def cmd_demo(args: argparse.Namespace) -> int:
    import httpx
    import uvicorn

    from .app import create_app
    from .simulator import align_demo_timestamps, simulate

    # Atomically reserve a new file. SQLite can also replay old sidecars.
    db_path = Path(args.db).absolute()
    if "?" in str(db_path):
        print("Choose a demo path without a question mark.", file=sys.stderr)
        return 1
    try:
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(f"{db_path}{suffix}")
            if sidecar.exists() or sidecar.is_symlink():
                raise FileExistsError(str(sidecar))
        os.close(os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except OSError as exc:
        print(f"Cannot reserve demo database ({exc}). Choose a new --db path.", file=sys.stderr)
        return 1
    settings = Settings(
        database_url=URL.create("sqlite", database=str(db_path)).render_as_string(),
        admin_password=DEMO_PASSWORD,
    )
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        if not thread.is_alive():
            return 1
        time.sleep(0.1)

    base_url = f"http://127.0.0.1:{args.port}"
    with httpx.Client(base_url=base_url, timeout=30, trust_env=False) as client:
        result = simulate(client, (settings.admin_username, settings.admin_password), utcnow())
    with app.state.eha.db.sessions() as session:
        align_demo_timestamps(session)
    print(f"Simulated {result.devices} devices, {result.reports} reports accepted, {len(result.rejected)} rejected.")
    for line in result.rejected[:5]:
        print("  rejected:", line)
    if args.no_serve:
        server.should_exit = True
        thread.join()
        app.state.eha.db.engine.dispose()
        return 0
    print(f"\nDashboard: {base_url}/  (see README for demo login)")
    print("These credentials are for this local demo only. Press Ctrl+C to stop.")
    try:
        while thread.is_alive():
            thread.join(0.5)
    except KeyboardInterrupt:
        server.should_exit = True
        thread.join()
    app.state.eha.db.engine.dispose()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= getattr(args, "port", 8112) <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.command == "create-code":
        if args.ttl_hours is not None and not 1 <= args.ttl_hours <= 720:
            parser.error("TTL must be between 1 and 720 hours")
        if len(args.label or "") > 200:
            parser.error("label exceeds 200 characters")
    if args.command == "admin-record":
        from getpass import getpass

        from .access import account_record

        if not sys.stdin.isatty():
            parser.error("admin-record requires a terminal")
        first = getpass()
        if first != getpass("Confirm password: "):
            parser.error("passwords differ")
        try:
            print(account_record(args.username, first))
        except ValueError as exc:
            parser.error(str(exc))
        return 0
    if args.command == "demo":
        return cmd_demo(args)
    settings = Settings.from_env()
    if args.command == "prune":
        if (
            not 1 <= args.days <= 36500
            or args.days * 1440 <= settings.max_report_age_hours * 60 + settings.max_clock_skew_minutes
        ):
            parser.error("retention must exceed the report acceptance window and be at most 36500 days")
        with _session(settings) as session:
            count = prune_reports(session, utcnow() - timedelta(days=args.days), apply=args.apply)
        print("Removed" if args.apply else "Would remove", count, "historical reports")
        return 0
    if args.command == "serve":
        _serve(settings, args.host, args.port)
        return 0
    if args.command == "init-db":
        with _session(settings):
            pass
        print("tables created")
        return 0
    if args.command == "create-code":
        return cmd_create_code(settings, args)
    if args.command == "list-devices":
        return cmd_list_devices(settings)
    if args.command == "revoke":
        return cmd_revoke(settings, args.device_id)
    return 2  # pragma: no cover - argparse rejects unknown commands


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
