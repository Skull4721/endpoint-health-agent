"""Regression cases for data integrity, enrollment boundaries, and evidence quality."""

from __future__ import annotations

import io
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from helpers import ADMIN, NOW, _test_postgres_url, bearer, enroll, ok, sample_report, unknown
from sqlalchemy import func, select

from eha_agent import cli as agent
from eha_agent.collectors.linux import parse_admins, parse_apt_history
from eha_agent.collectors.windows import parse_bitlocker, parse_firewall
from eha_agent.commands import CollectorError
from eha_agent.config import AgentConfig
from eha_agent.outbox import Outbox
from eha_agent.sender import BackoffState, Sender, compute_backoff
from eha_agent.transport import HttpTransport, Response, TransportError, _response, validate_server_url
from eha_server import cli
from eha_server.fleet import _csv_safe
from eha_server.models import Device, Report
from eha_server.policy import Outcome, evaluate, load_policy
from eha_server.schemas import ReportIn
from eha_server.services import ServiceError, authenticate_device, ingest_report, revoke_device
from eha_server.settings import DEFAULT_POLICY, Settings
from eha_server.simulator import SimulationResult

POLICY = load_policy(DEFAULT_POLICY.read_text(encoding="utf-8"))


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm", "-journal"])
def test_demo_preserves_existing_files(tmp_path, suffix):
    db = tmp_path / "sample.db"
    existing = tmp_path / f"sample.db{suffix}"
    existing.write_bytes(b"preserve")
    assert cli.main(["demo", "--no-serve", "--db", str(db)]) == 1
    assert existing.read_bytes() == b"preserve"
    if suffix:
        assert not db.exists()


def test_demo_never_uses_production_configuration(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ADMIN_PASSWORD", "synthetic-private-value")
    monkeypatch.setenv("ADMIN_USERNAME", "operations")
    monkeypatch.setenv("POLICY_PATH", str(tmp_path / "missing"))
    simulate = MagicMock(return_value=SimulationResult())
    monkeypatch.setattr("eha_server.simulator.simulate", simulate)
    monkeypatch.setattr("uvicorn.Server.run", lambda server: setattr(server, "started", True))
    assert cli.main(["demo", "--db", str(tmp_path / "new.db")]) == 0
    assert simulate.call_args.args[1] == ("admin", cli.DEMO_PASSWORD)
    assert "synthetic-private-value" not in capsys.readouterr().out


@pytest.mark.parametrize("value", [" ", "change-me-to-a-long-random-value", cli.DEMO_PASSWORD])
def test_placeholder_credentials_disable_admin(monkeypatch, value):
    monkeypatch.setenv("ADMIN_PASSWORD", value)
    assert not Settings.from_env(None).admin_password


@pytest.mark.parametrize(
    "url",
    [
        "sqlite:///real.db",
        "postgresql+psycopg://localhost/primary",
        "postgresql+psycopg://localhost/unit_test?options=override",
    ],
)
def test_unsafe_test_db_rejected(url):
    with pytest.raises(ValueError):
        _test_postgres_url(url)


def test_writes_require_intent_and_code_creation_has_a_limit(client):
    path = "/api/v1/admin/enrollment-codes"
    assert client.post(path, json={}, auth=ADMIN).status_code == 403
    assert client.post(path, json={"label": "a" * 5000}).status_code == 401
    headers = {"X-EHA-Admin": "1"}
    assert client.post(path, json={"label": "a" * 5000}, auth=ADMIN, headers=headers).status_code == 413
    assert client.post(path, content=b"{}", auth=ADMIN, headers=headers).status_code == 415
    assert client.post(path, json={"label": "a\x00b"}, auth=ADMIN, headers=headers).status_code == 422
    device_id, token = enroll(client)
    assert client.post(f"/api/v1/admin/devices/{device_id}/revoke", auth=ADMIN).status_code == 403
    assert client.post("/api/v1/reports", json=sample_report(), headers=bearer(token)).status_code == 202


def test_stale_authentication_snapshot_cannot_regress_latest_report(client):
    device_id, token = enroll(client)
    sessions = client.app.state.eha.db.sessions
    with sessions() as a, sessions() as b:
        first = authenticate_device(a, token)
        second = authenticate_device(b, token)
        recent = ingest_report(a, first, ReportIn.model_validate(sample_report("NEW")), NOW, 168, 10)
        old = sample_report("OLD", NOW - timedelta(hours=2))
        ingest_report(b, second, ReportIn.model_validate(old), NOW - timedelta(hours=1), 168, 10)
    with sessions() as read:
        device = read.get(Device, device_id)
        assert (device.hostname, device.last_collected_at, device.last_seen_at, device.latest_report_id) == (
            "NEW",
            NOW,
            NOW,
            recent.id,
        )
        assert read.scalar(select(func.count()).select_from(Report)) == 2


def test_revocation_wins_before_write(client):
    device_id, token = enroll(client)
    sessions = client.app.state.eha.db.sessions
    with sessions() as stale, sessions() as admin:
        device = authenticate_device(stale, token)
        revoke_device(admin, device_id, NOW)
        with pytest.raises(ServiceError) as err:
            ingest_report(stale, device, ReportIn.model_validate(sample_report()), NOW, 168, 10)
        assert err.value.status_code == 401
    with sessions() as read:
        assert read.scalar(select(func.count()).select_from(Report)) == 0
        assert read.get(Device, device_id).last_seen_at is None


def test_only_identical_retries_are_acknowledged(client):
    _, token = enroll(client)
    data = sample_report()

    def send():
        return client.post("/api/v1/reports", json=data, headers=bearer(token))

    assert send().status_code == 202
    assert send().json()["detail"] == "report already received"
    data["hostname"] = "OTHER"
    assert send().json()["detail"] == "report identity conflict"


@pytest.mark.parametrize(
    "check",
    [
        {"os": ok({"name": "other", "family": "linux"})},
        {"os": ok({"name": "bad\x00name", "family": "windows"})},
        {"uptime": ok({"uptime_days": "Infinity"})},
        {"firewall": unknown("bad\x00error")},
    ],
)
def test_invalid_values_rejected_before_write(client, check):
    _, token = enroll(client)
    r = client.post("/api/v1/reports", json=sample_report(**check), headers=bearer(token))
    assert r.status_code == 422


def test_no_checks_cannot_look_healthy(client):
    _, token = enroll(client)
    report = sample_report()
    report["checks"] = {}
    result = client.post("/api/v1/reports", json=report, headers=bearer(token)).json()
    assert result["compliance"] == "noncompliant"
    assert {"firewall-on", "antivirus-active", "local-admins-windows"} <= set(result["failing_rules"])


def test_cannot_call_unverified_rules_passed(client):
    device_id, token = enroll(client)
    report = sample_report(encryption=unknown(), logged_in_users=unknown())
    assert client.post("/api/v1/reports", json=report, headers=bearer(token)).status_code == 202
    page = client.get(f"/devices/{device_id}", auth=ADMIN).text
    assert "Some checks could not be verified" in page
    assert "every rule that applies" not in page
    assert "nobody" not in page


@pytest.mark.parametrize(
    ("name", "check", "rule"),
    [
        ("firewall", {"enabled": True, "profiles": {"Public": False}}, "firewall-on"),
        ("firewall", {"enabled": True, "profiles": {"Public": True}}, "firewall-on"),
        ("antivirus", {"product": "Defender", "enabled": True}, "antivirus-active"),
        (
            "antivirus",
            {"product": "Defender", "enabled": True, "signature_updated_at": "2027-01-01T00:00:00Z"},
            "av-signatures-current",
        ),
        ("patches", {"last_installed_at": "2027-01-01T00:00:00Z"}, "patched-30-days"),
        ("disks", {"volumes": []}, "disk-free-15"),
        ("local_admins", {"members": []}, "local-admins-windows"),
    ],
)
def test_incomplete_or_contradictory_evidence_cannot_pass(name, check, rule):
    e = evaluate(POLICY, sample_report(**{name: ok(check)}), NOW)
    assert next(r.outcome for r in e.results if r.rule_id == rule) in (Outcome.UNKNOWN, Outcome.FAIL)


def test_primary_group_is_included_and_linux_names_are_case_sensitive():
    admins = parse_admins(
        "wheel:x:10:", "root:x:0:0::/:/bin/sh\nITADMIN:x:1100:10::/:/bin/sh\nansible:x:0:10::/:/bin/sh"
    )
    assert [m["name"] for m in admins["members"]] == ["root", "ansible", "ITADMIN"]
    e = evaluate(POLICY, sample_report(os_family="linux", local_admins=ok(admins)), NOW)
    reason = next(r.reason for r in e.failing if r.rule_id == "local-admins-linux")
    assert "ansible" in reason and "ITADMIN" in reason


def test_failed_apt_upgrade_does_not_advance_patch_date():
    history = (
        "Start-Date: 2026-10-01  10:00:00\nUpgrade: a\nEnd-Date: 2026-10-01  10:02:00\n\n"
        "Start-Date: 2026-11-01  10:00:00\nUpgrade: b\nError: failed\nEnd-Date: 2026-11-01  10:02:00\n"
    )
    assert parse_apt_history(history, UTC) == datetime(2026, 10, 1, 10, 2, tzinfo=UTC)


def test_partial_windows_encryption_and_firewall_evidence():
    entry = {"VolumeType": "OperatingSystem", "ProtectionStatus": "On", "VolumeStatus": "EncryptionInProgress"}
    assert not parse_bitlocker([entry])["system_volume_encrypted"]
    with pytest.raises(CollectorError):
        parse_firewall([{"Name": "Public", "Enabled": True}])
    with pytest.raises(CollectorError):
        parse_firewall([{"Name": p, "Enabled": 2} for p in ["Domain", "Public", "Private"]])


@pytest.mark.parametrize("value", ["  =text", "\ntext", " ＋text"])
def test_csv_leading_whitespace_and_unicode(value):
    assert _csv_safe(value).startswith("'")


@pytest.mark.parametrize(("status", "body"), [(200, {}), (202, {}), (409, {"detail": "conflict"}), (302, {})])
def test_uncertain_delivery_retains_data(tmp_path, status, body):
    outbox = Outbox(tmp_path)
    outbox.enqueue(sample_report())
    transport = MagicMock()
    transport.post.return_value = Response(status, body)
    result = Sender(outbox, transport, "test", tmp_path / "state.json").flush(NOW)
    assert not result.ok and result.remaining == 1


def test_invalid_response_handling():
    assert "raw" in _response(502, io.BytesIO(b"\xff")).body
    with pytest.raises(TransportError):
        _response(200, io.BytesIO(b"x" * 65537))
    with pytest.raises(ValueError):
        validate_server_url("https://user@example.org")
    client = HttpTransport("https://health.example.org")
    redirect = next(h for h in client.opener.handlers if hasattr(h, "redirect_request"))
    assert redirect.redirect_request(None, None, 302, "", {}, "https://example.org/") is None


def test_unreadable_and_malformed_queue_entries(tmp_path, monkeypatch):
    outbox = Outbox(tmp_path)
    outbox.enqueue(sample_report())
    file = outbox.pending()[0].path
    (tmp_path / "report-bad.json").write_bytes(b"\xff")
    assert len(outbox.pending()) == 1
    with monkeypatch.context() as patch:
        patch.setattr(type(file), "read_text", MagicMock(side_effect=PermissionError("busy")))
        assert not outbox.pending()
    assert file.exists()
    state = tmp_path / "backoff.json"
    state.write_text("[]")
    assert BackoffState.load(state) == BackoffState()
    assert compute_backoff(2000, 900.0, 21600.0, lambda: 1.0) == 21600.0


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode")
def test_stale_temp_is_never_reused(tmp_path):
    target = tmp_path / "agent.json"
    stale = target.with_suffix(".tmp")
    stale.write_text("unrelated")
    stale.chmod(0o644)
    AgentConfig("https://health.example.org").save(target)
    assert target.stat().st_mode & 0o777 == 0o600
    assert stale.read_text() == "unrelated"


def test_reenrollment_uses_new_queue_and_malformed_reply_is_rejected(tmp_path, monkeypatch):
    config = tmp_path / "agent.json"
    queue = tmp_path / "q"
    old = Outbox(queue)
    old.enqueue(sample_report())
    transport = MagicMock(base_url="https://health.example.org")
    monkeypatch.setattr(agent, "HttpTransport", lambda *args, **kwargs: transport)
    args = [
        "enroll",
        "--server",
        transport.base_url,
        "--code-stdin",
        "--config",
        str(config),
        "--queue-dir",
        str(queue),
    ]
    monkeypatch.setattr("sys.stdin", io.StringIO("EXAMPLE1\nEXAMPLE2\n"))
    transport.post.return_value = Response(201, {})
    assert agent.main(args) == agent.EXIT_ENROLL_FAILED
    transport.post.return_value = Response(201, {"device_id": "new", "device_token": "example"})
    assert agent.main(args) == agent.EXIT_OK
    assert AgentConfig.load(config).queue_dir != str(queue)
    assert len(old) == 1
