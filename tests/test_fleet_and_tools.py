"""Fleet helpers, the simulator, the server CLI and an agent-to-server round trip."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from helpers import ADMIN, NOW, FakePsutil, make_ctx, ok, sample_report, windows_runner

from eha_agent.outbox import Outbox
from eha_agent.report import build_report
from eha_agent.sender import Sender
from eha_agent.transport import Response
from eha_server import cli as server_cli
from eha_server.fleet import DeviceRow, DeviceState, classify, noncompliance_csv, sort_rows, sparkline, summarise
from eha_server.policy import Evaluation, Outcome, RuleResult, Severity, evaluate, load_policy
from eha_server.simulator import DEMO_FLEET, SimDevice, align_demo_timestamps, simulate

POLICY = load_policy((Path(__file__).parent.parent / "config" / "policy.yaml").read_text(encoding="utf-8"))


def evaluation(*failures: tuple[str, Severity, str]) -> Evaluation:
    return Evaluation([RuleResult(rid, rid.title(), sev, Outcome.FAIL, reason, "") for rid, sev, reason in failures])


def row(hostname: str, state: DeviceState, *failures) -> DeviceRow:
    return DeviceRow(
        hostname.lower(),
        hostname,
        "windows",
        None,
        NOW,
        NOW - timedelta(hours=1),
        state,
        evaluation(*failures) if state is not DeviceState.PENDING else None,
    )


class TestFleetHelpers:
    def test_classify(self):
        healthy = Evaluation()
        failing = evaluation(("fw", Severity.HIGH, "off"))
        assert classify(None, None, NOW, 24) is DeviceState.PENDING
        assert classify(NOW - timedelta(hours=25), failing, NOW, 24) is DeviceState.STALE
        assert classify(NOW - timedelta(hours=23), failing, NOW, 24) is DeviceState.NONCOMPLIANT
        assert classify(NOW, healthy, NOW, 24) is DeviceState.COMPLIANT

    def test_sort_and_summary(self):
        rows = [
            row("ok-1", DeviceState.COMPLIANT),
            row("low-1", DeviceState.NONCOMPLIANT, ("reboot", Severity.LOW, "pending")),
            row("crit-1", DeviceState.NONCOMPLIANT, ("fw", Severity.CRITICAL, "off")),
            row("stale-1", DeviceState.STALE, ("fw", Severity.CRITICAL, "off")),
            row("new-1", DeviceState.PENDING),
            row("crit-2", DeviceState.NONCOMPLIANT, ("fw", Severity.CRITICAL, "off"), ("disk", Severity.MEDIUM, "x")),
        ]
        assert [r.hostname for r in sort_rows(rows)] == ["crit-2", "crit-1", "low-1", "stale-1", "new-1", "ok-1"]
        summary = summarise(rows)
        assert summary.counts == {
            DeviceState.COMPLIANT: 1,
            DeviceState.NONCOMPLIANT: 3,
            DeviceState.STALE: 1,
            DeviceState.PENDING: 1,
        }
        # Stale devices are counted as stale, not in the failure ranking.
        assert summary.top_failing_rules[0] == ("fw", "Fw", Severity.CRITICAL, 2)
        assert [r[0] for r in summary.top_failing_rules] == ["fw", "disk", "reboot"]

    def test_csv_blocks_formula_injection(self):
        rows = [
            row(
                "WS-1",
                DeviceState.NONCOMPLIANT,
                ("admins", Severity.HIGH, '=HYPERLINK("http://evil")'),
                ("x", Severity.LOW, "-2+3"),
                ("y", Severity.LOW, "@SUM(A1)"),
            )
        ]
        parsed = list(csv.reader(io.StringIO(noncompliance_csv(rows, 24))))
        assert [line[-1] for line in parsed[1:]] == ['\'=HYPERLINK("http://evil")', "'-2+3", "'@SUM(A1)"]

    def test_csv_skips_compliant_and_pending(self):
        text = noncompliance_csv([row("A", DeviceState.COMPLIANT), row("B", DeviceState.PENDING)], 24)
        assert text.strip().splitlines() == [
            ",".join(["hostname", "device_id", "os", "state", "last_data_utc", "rule_id", "severity", "reason"])
        ]

    def test_sparkline(self):
        line = sparkline([10, None, 30], width=100, height=20, pad=0)
        assert line.points == "0.0,20.0 100.0,0.0"
        assert (line.latest, line.minimum, line.maximum) == (30, 10, 30)
        assert sparkline([None, None]).points == ""
        flat = sparkline([5.0], width=100, height=20, pad=0, floor=0, ceiling=10)
        assert flat.points == "0.0,10.0 100.0,10.0"


class ClientTransport:
    """Lets the real agent Sender talk to the FastAPI app in-process."""

    def __init__(self, client: TestClient) -> None:
        self.client = client

    def post(self, path, payload, token=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        response = self.client.post(path, json=payload, headers=headers)
        return Response(response.status_code, response.json())


def test_agent_report_round_trip_through_server(client, tmp_path):
    """A report built by the real Windows collectors passes server validation and policy."""
    code = client.post("/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={}).json()[
        "code"
    ]
    token = client.post(
        "/api/v1/enroll", json={"enrollment_code": code, "hostname": "WS-ACCT-01", "os_family": "windows"}
    ).json()["device_token"]
    built = build_report(make_ctx(windows_runner(), psutil=FakePsutil()), "Windows", "WS-ACCT-01")
    outbox = Outbox(tmp_path / "queue")
    outbox.enqueue(built)
    outbox.enqueue(built)  # same report_id queued twice (e.g. lost response): second is a duplicate
    sender = Sender(outbox, ClientTransport(client), token, tmp_path / "queue" / "state.json", sleep=lambda s: None)
    result = sender.flush(NOW)
    assert (result.sent, result.duplicates, result.remaining) == (1, 1, 0)

    device = client.get("/api/v1/devices", auth=ADMIN).json()[0]
    assert device["os"] == "Windows 11 Pro"
    # The fixture admins include an Azure AD user the shipped policy does not allow.
    assert [r["rule_id"] for r in device["failing_rules"]] == ["local-admins-windows"]


def test_simulator_builds_a_varied_fleet(client):
    result = simulate(client, ADMIN, NOW, days=1, interval_hours=12)
    assert result.devices == len(DEMO_FLEET) == 25
    assert result.rejected == []
    states = Counter(d["state"] for d in client.get("/api/v1/devices", auth=ADMIN).json())
    assert states == {"noncompliant": 13, "compliant": 9, "stale": 3}
    with client.app.state.eha.db.sessions() as session:
        align_demo_timestamps(session)
    stale = next(d for d in client.get("/api/v1/devices", auth=ADMIN).json() if d["hostname"] == "lnx-backup-01")
    assert stale["last_seen_at"] < (NOW - timedelta(hours=90)).isoformat()


def test_simulated_reports_validate_and_trend():
    import random

    from eha_server.schemas import ReportIn
    from eha_server.simulator import baseline_for, make_report

    rng = random.Random(1)
    device = SimDevice("LT-X", "windows", "Windows 11 Pro", "23H2", "22631.1", frozenset({"low_disk"}))
    base = baseline_for(device, rng)
    first = make_report(device, base, NOW - timedelta(days=5), 0.0, NOW, rng)
    last = make_report(device, base, NOW, 1.0, NOW, rng)
    ReportIn.model_validate(first)
    disk = lambda r: r["checks"]["disks"]["data"]["volumes"][0]["free_percent"]  # noqa: E731
    assert disk(first) > 20 > 15 > disk(last)
    assert not evaluate(POLICY, last, NOW).compliant


class TestServerCli:
    @pytest.fixture
    def env(self, monkeypatch, db_url):
        monkeypatch.setenv("DATABASE_URL", db_url)

    def test_init_create_list_revoke(self, env, capsys):
        assert server_cli.main(["init-db"]) == 0
        assert server_cli.main(["create-code", "--label", "laptop", "--ttl-hours", "2"]) == 0
        out = capsys.readouterr().out
        code = out.strip().splitlines()[-1].split()[0]
        assert len(code) == 19 and "single use" in out

        from eha_server.db import Database
        from eha_server.schemas import EnrollIn
        from eha_server.services import enroll_device
        from eha_server.settings import Settings

        database = Database(Settings.from_env().database_url)
        with database.sessions() as session:
            device, _ = enroll_device(
                session, EnrollIn(enrollment_code=code, hostname="LT-1", os_family="windows"), NOW
            )
        database.engine.dispose()

        assert server_cli.main(["list-devices"]) == 0
        assert "LT-1" in capsys.readouterr().out
        assert server_cli.main(["revoke", device.id]) == 0
        assert server_cli.main(["revoke", "missing"]) == 1
        assert server_cli.main(["list-devices"]) == 0
        assert "revoked" in capsys.readouterr().out

    def test_demo_without_serving(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setenv("ADMIN_PASSWORD", "")
        # 8112 is this project's assigned port; the demo binds 127.0.0.1 only.
        code = server_cli.main(["demo", "--no-serve", "--db", str(tmp_path / "demo.db"), "--port", "8112"])
        assert code == 0
        assert "Simulated 25 devices" in capsys.readouterr().out


def test_report_ingest_returns_latest_os(client):
    from helpers import bearer, enroll

    _, token = enroll(client)
    report = sample_report(os=ok({"family": "windows", "name": "Windows 11 Enterprise"}))
    client.post("/api/v1/reports", json=report, headers=bearer(token))
    assert client.get("/api/v1/devices", auth=ADMIN).json()[0]["os"] == "Windows 11 Enterprise"


def test_settings_from_env_and_dotenv(tmp_path, monkeypatch):
    from eha_server.settings import Settings

    dotenv = tmp_path / ".env"
    dotenv.write_text('# comment\nADMIN_PASSWORD="from-file"\nMAX_REPORT_BYTES=1000\nnot a pair\n')
    monkeypatch.setenv("MAX_REPORT_BYTES", "2000")
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    settings = Settings.from_env(dotenv)
    assert settings.admin_password == "from-file"
    assert settings.max_report_bytes == 2000  # real environment wins
    assert Settings.from_env(tmp_path / "missing").admin_password == ""
