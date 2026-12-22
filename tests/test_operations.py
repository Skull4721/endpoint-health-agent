"""Exercise deployment, bounded collectors, queueing and database maintenance."""

from __future__ import annotations

import gzip
import io
import json
import logging
import sqlite3
import subprocess
import sys
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from helpers import (
    ADMIN,
    NOW,
    FakePsutil,
    FakeRunner,
    Partition,
    Session,
    Usage,
    bearer,
    enroll,
    make_ctx,
    ok,
    sample_report,
)
from sqlalchemy import inspect, select, update
from sqlalchemy.exc import OperationalError

from eha_agent import cli as agent
from eha_agent.collectors import common, linux, windows
from eha_agent.collectors.base import run_checks
from eha_agent.commands import MAX_OUTPUT, CollectorError, SubprocessRunner
from eha_agent.config import AgentConfig
from eha_agent.outbox import Outbox
from eha_agent.sender import Sender
from eha_agent.transport import Response
from eha_server import cli
from eha_server.access import account_record, read_accounts
from eha_server.db import Database, init_db
from eha_server.models import Device, Report, RetiredReport, SchemaRevision
from eha_server.policy import evaluate, load_policy
from eha_server.services import prune_reports
from eha_server.settings import DEFAULT_POLICY, Settings


def test_legacy_upgrade_and_restore(tmp_path):
    original = tmp_path / "original.db"
    saved = tmp_path / "backup.db"
    db = Database(f"sqlite:///{original}")
    Device.__table__.create(db.engine)
    Report.__table__.create(db.engine)
    with db.engine.begin() as conn:
        conn.exec_driver_sql("DROP INDEX ix_reports_cleanup")
        conn.execute(
            Device.__table__.insert(),
            {"id": "abc", "hostname": "A", "token_hash": "t", "os_family": "linux", "enrolled_at": NOW},
        )
    with sqlite3.connect(original) as src, sqlite3.connect(saved) as dst:
        src.backup(dst)
    src.close()
    dst.close()
    init_db(db.engine)
    assert "ix_reports_cleanup" in {index["name"] for index in inspect(db.engine).get_indexes("reports")}
    with db.engine.begin() as conn:
        conn.execute(update(SchemaRevision).values(version=3))
    with pytest.raises(RuntimeError, match="revision"):
        init_db(db.engine)
    db.engine.dispose()
    restore = Database(f"sqlite:///{saved}")
    init_db(restore.engine)
    init_db(restore.engine)
    with restore.sessions() as session:
        assert session.get(Device, "abc").hostname == "A"
    restore.engine.dispose()


def test_retention_preserves_latest_and_uuid(client, clock):
    device_id, token = enroll(client)
    old = sample_report()
    new = sample_report(collected_at=NOW + timedelta(minutes=1))
    for report in (old, new):
        assert client.post("/api/v1/reports", headers=bearer(token), json=report).status_code == 202
    clock.advance(days=100)
    cutoff = clock() - timedelta(days=90)
    sessions = client.app.state.eha.db.sessions
    with sessions() as session:
        assert prune_reports(session, cutoff) == 1
        assert len(session.scalars(select(Report)).all()) == 2
    with sessions() as session:
        assert prune_reports(session, cutoff, apply=True) == 1
        assert prune_reports(session, cutoff, apply=True) == 0
        latest = session.scalar(select(Report))
        assert latest.report_uuid == new["report_id"] and latest.id == session.get(Device, device_id).latest_report_id
        assert session.get(RetiredReport, old["report_id"]) is not None
    old["collected_at"] = clock().isoformat()
    assert client.post("/api/v1/reports", headers=bearer(token), json=old).status_code == 409


def test_fleet_paging_and_aging(client, clock):
    _, token = enroll(client, "PENDING")
    report = sample_report(
        antivirus=ok(
            {
                "product": "AV",
                "enabled": True,
                "realtime_enabled": True,
                "signature_updated_at": (NOW - timedelta(days=3)).isoformat(),
            }
        )
    )
    assert client.post("/api/v1/reports", headers=bearer(token), json=report).status_code == 202
    with client.app.state.eha.db.sessions() as session:
        session.add_all(
            Device(id=str(i), hostname=f"DEV-{i:03d}", os_family="linux", token_hash=str(i), enrolled_at=NOW)
            for i in range(102)
        )
        session.commit()
    first = client.get("/api/v1/devices", auth=ADMIN)
    assert first.headers["X-Total-Count"] == "103" and len(first.json()) == 100
    page = client.get("/api/v1/devices?limit=2&offset=100", auth=ADMIN)
    assert [r["hostname"] for r in page.json()] == ["DEV-100", "DEV-101"]
    assert client.get("/api/v1/devices?limit=501", auth=ADMIN).status_code == 422
    assert "DEV-100" in client.get("/?q=DEV&page=2", auth=ADMIN).text
    clock.advance(seconds=1)
    assert client.get("/api/v1/devices?limit=1", auth=ADMIN).json()[0]["state"] == "noncompliant"
    assert "av-signatures-current" in client.get("/api/v1/exports/noncompliance.csv", auth=ADMIN).text
    assert (
        "Current policy"
        in client.get("/devices/" + client.get("/api/v1/devices", auth=ADMIN).json()[0]["device_id"], auth=ADMIN).text
    )


def test_admin_logs_and_throttle(client, monkeypatch):
    audit = MagicMock()
    monkeypatch.setattr(logging.getLogger("uvicorn.error"), "log", audit)
    device_id, token = enroll(client, "PRIVATE-INVENTORY")
    sent = client.post("/api/v1/reports", headers=bearer(token), content=b"bad")
    assert sent.status_code == 422
    client.post(f"/api/v1/admin/devices/{device_id}/revoke", auth=ADMIN, headers={"X-EHA-Admin": "1"})
    events = [json.loads(call.args[1]) for call in audit.call_args_list]
    assert any(
        e["actor"] == "admin" and e["operation"].endswith("/revoke") and e["device_id"] == device_id for e in events
    )
    assert sent.headers["X-Request-ID"] in {e["request_id"] for e in events}
    for value in (token, ADMIN[1], "PRIVATE-INVENTORY"):
        assert value not in str(events)
    for _ in range(12):
        assert client.get("/", auth=("tech", "invalid")).status_code == 401
    assert client.get("/", auth=ADMIN).status_code == 429
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    monkeypatch.setattr(
        client.app.state.eha.db, "sessions", MagicMock(side_effect=OperationalError("db", {}, Exception()))
    )
    assert client.get("/readyz").status_code == 503
    assert client.get("/healthz").status_code == 200


def test_named_admin(settings, make_client, tmp_path):
    record = account_record("acct1", "private-test-user-credential")
    path = tmp_path / "admin.users"
    path.write_text(record)
    assert "private-test-user-credential" not in record
    with pytest.raises(ValueError):
        replace(settings, admin_users_file=path)
    client = make_client(replace(settings, admin_password="", admin_users_file=path))
    assert client.get("/", auth=ADMIN).status_code == 401
    assert client.get("/", auth=("acct1", "private-test-user-credential")).status_code == 200
    path.write_text(record + "\n" + record)
    with pytest.raises(ValueError):
        read_accounts(path)


@pytest.mark.parametrize(
    "args",
    [
        ["create-code", "--ttl-hours", "0"],
        ["create-code", "--ttl-hours", "721"],
        ["serve", "--port", "65536"],
        ["prune", "--days", "7"],
    ],
)
def test_cli_rejects_out_of_range(args):
    with pytest.raises(SystemExit):
        cli.main(args)


@pytest.mark.parametrize(
    "option",
    [
        "max_report_age_hours",
        "max_report_bytes",
        "history_points",
        "max_clock_skew_minutes",
        "enrollment_code_ttl_hours",
    ],
)
def test_invalid_settings(option):
    with pytest.raises(ValueError):
        Settings(**{option: -1})
    with pytest.raises(ValueError):
        AgentConfig("https://health.example", request_timeout=float("nan"))


def test_limited_collectors(tmp_path, monkeypatch):
    ctx = make_ctx(
        FakeRunner(),
        tmp_path,
        FakePsutil(
            partitions=[Partition(str(i), str(i), "ntfs", "") for i in range(65)],
            usage={str(i): Usage(100, 80, 20, 80) for i in range(65)},
            users=[Session(str(i), "", None, 0) for i in range(201)],
        ),
    )
    results = run_checks(
        {
            "disks": common.collect_disks,
            "logged_in_users": common.collect_logged_in_users,
            "local_admins": lambda _: {"members": [{"name": "user"}] * 501},
            "os": lambda _: {"name": "x" * 201},
            "uptime": common.collect_uptime,
        },
        ctx,
    )
    for check in ["disks", "logged_in_users", "local_admins", "os"]:
        assert results[check]["status"] == "unknown" and "exceed" in results[check]["error"]
    assert results["uptime"]["status"] == "ok"
    monkeypatch.setattr(common, "DISK_TIMEOUT", 0.01)
    monkeypatch.setattr(ctx.psutil, "disk_usage", lambda _: time.sleep(0.1))
    with pytest.raises(CollectorError, match="timed out"):
        common.collect_disks(ctx)
    with gzip.open(tmp_path / "large.gz", "wb") as handle:
        handle.write(b"x" * (MAX_OUTPUT + 1))
    with pytest.raises(CollectorError, match="exceeds"):
        ctx.read_text("/large.gz")
    with pytest.raises(CollectorError, match="exceeds"):
        SubprocessRunner().run([sys.executable, "-c", f"print('x'*{MAX_OUTPUT + 1})"])


def test_conflict_does_not_block_delivery(tmp_path):
    queue = Outbox(tmp_path, 2)
    for i in range(3):
        assert queue.enqueue({"report_id": str(i)}) == int(i == 2)
    with queue.exclusive() as acquired:
        assert acquired
        script = "from pathlib import Path; from eha_agent.outbox import Outbox; import sys\n"
        script += "with Outbox(Path(sys.argv[1])).exclusive() as flag: print(flag)"
        child = subprocess.run(
            [sys.executable, "-c", script, str(tmp_path)], capture_output=True, text=True, check=True, timeout=15
        )
        assert child.stdout.strip() == "False"
        assert queue.metrics(2)["high_water"] == 2
    with queue.exclusive() as acquired:
        assert acquired
        transport = MagicMock()
        transport.post.side_effect = [Response(409, {}), Response(202, {"status": "accepted"})]
        result = Sender(queue, transport, "id", tmp_path / "state.json").flush(NOW)
        assert (result.conflicts, result.sent, result.remaining) == (1, 1, 1)
        assert queue.pending()[0].payload["report_id"] == "1"
        assert queue.metrics(1)["high_water"] == 2 and queue.metrics(1)["oldest_seconds"] >= 0


def test_protected_input(monkeypatch, capsys):
    private = "PRIVATE-TEST-CODE"
    monkeypatch.setattr(sys, "stdin", io.StringIO(private + "\n"))
    transport = MagicMock()
    monkeypatch.setattr(agent, "HttpTransport", lambda *a, **kw: transport)
    transport.post.return_value = Response(403, {"detail": private})
    assert agent.main(["enroll", "--server", "https://example.test", "--code-stdin"]) == 3
    assert private not in str(capsys.readouterr())
    assert "--code " not in Path("install/linux/install.sh").read_text()
    assert "$EnrollmentCode" not in Path("install/windows/Install-HealthAgent.ps1").read_text()


def test_evidence_quality():
    policy = load_policy(DEFAULT_POLICY.read_text(encoding="utf-8"))
    report = sample_report(local_admins=ok({"members": [{"name": "OTHER\\Domain Admins"}]}))
    assert "local-admins-windows" in {r.rule_id for r in evaluate(policy, report, NOW).failing}
    assert windows.parse_security_center({"name": "AV", "state": 123}) == []
    assert linux.parse_dnf_history("1 | upgrade | 2026-10-10 02:00 | Upgrade | 3 **", NOW.tzinfo) is None
    assert linux.parse_dnf_history("1 | update | 2026-11-10 02:00 | Install | 1", NOW.tzinfo) is None
    assert not linux.parse_nft_ruleset('{"nftables":[{"chain":{"family":"ip","hook":"forward","policy":"drop"}}]}')
