"""Enrollment, device auth, ingest validation, admin API, export and dashboard."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from datetime import timedelta

import pytest
from helpers import ADMIN, NOW, bearer, enroll, ok, sample_report
from sqlalchemy import select

from eha_server.models import Device, EnrollmentCode
from eha_server.security import normalise_code


class TestEnrollment:
    def test_code_is_single_use(self, client):
        code = client.post("/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={}).json()[
            "code"
        ]
        body = {"enrollment_code": code, "hostname": "WS-1", "os_family": "windows"}
        first = client.post("/api/v1/enroll", json=body)
        assert first.status_code == 201
        assert first.json()["device_token"].startswith("eha_")
        replayed = client.post("/api/v1/enroll", json=body)
        assert replayed.status_code == 403
        assert replayed.json()["detail"] == "enrollment code is invalid, expired or already used"

    def test_wrong_code(self, client):
        response = client.post(
            "/api/v1/enroll",
            json={"enrollment_code": "AAAA-BBBB-CCCC-DDDD", "hostname": "WS-1", "os_family": "windows"},
        )
        assert response.status_code == 403

    def test_expired_code(self, client, clock):
        code = client.post(
            "/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={"ttl_hours": 1}
        ).json()["code"]
        clock.advance(hours=1, seconds=1)
        response = client.post(
            "/api/v1/enroll", json={"enrollment_code": code, "hostname": "WS-1", "os_family": "windows"}
        )
        assert response.status_code == 403

    def test_code_typed_in_lower_case_without_dashes(self, client):
        code = client.post("/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={}).json()[
            "code"
        ]
        typed = code.replace("-", "").lower()
        response = client.post(
            "/api/v1/enroll", json={"enrollment_code": typed, "hostname": "WS-1", "os_family": "windows"}
        )
        assert response.status_code == 201

    def test_normalise_code(self):
        assert normalise_code(" abcd efgh-ijkl mnop ") == "ABCD-EFGH-IJKL-MNOP"

    def test_only_hashes_are_stored(self, client):
        code = client.post("/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={}).json()[
            "code"
        ]
        token = client.post(
            "/api/v1/enroll", json={"enrollment_code": code, "hostname": "WS-1", "os_family": "windows"}
        ).json()["device_token"]
        with client.app.state.eha.db.engine.connect() as conn:
            rows = [*conn.execute(select(Device)), *conn.execute(select(EnrollmentCode))]
        dump = json.dumps([list(map(str, row)) for row in rows])
        assert token not in dump
        assert code not in dump

    @pytest.mark.parametrize(
        "body",
        [
            {"enrollment_code": "short", "hostname": "WS-1", "os_family": "windows"},
            {"enrollment_code": "AAAA-BBBB-CCCC-DDDD", "hostname": "bad host!", "os_family": "windows"},
            {"enrollment_code": "AAAA-BBBB-CCCC-DDDD", "hostname": "WS-1", "os_family": "macos"},
        ],
    )
    def test_invalid_enroll_body(self, client, body):
        assert client.post("/api/v1/enroll", json=body).status_code == 422

    def test_enroll_body_limit(self, client):
        response = client.post("/api/v1/enroll", content=b"x" * 5000, headers={"Content-Type": "application/json"})
        assert response.status_code == 413


class TestDeviceAuth:
    def test_missing_token(self, client):
        response = client.post("/api/v1/reports", json=sample_report())
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"

    @pytest.mark.parametrize("header", ["Bearer eha_wrong", "Basic abc", "Bearer ", "eha_token"])
    def test_wrong_token(self, client, header):
        enroll(client)
        response = client.post("/api/v1/reports", json=sample_report(), headers={"Authorization": header})
        assert response.status_code == 401

    def test_revoked_token(self, client):
        device_id, token = enroll(client)
        assert client.post("/api/v1/reports", json=sample_report(), headers=bearer(token)).status_code == 202
        revoked = client.post(f"/api/v1/admin/devices/{device_id}/revoke", auth=ADMIN, headers={"X-EHA-Admin": "1"})
        assert revoked.status_code == 200
        response = client.post("/api/v1/reports", json=sample_report(), headers=bearer(token))
        assert response.status_code == 401
        assert response.json()["detail"] == "invalid or revoked device token"
        # Revoked devices drop out of the fleet view.
        assert client.get("/api/v1/devices", auth=ADMIN).json() == []

    def test_revoke_is_idempotent_and_unknown_device(self, client):
        device_id, _ = enroll(client)
        first = client.post(
            f"/api/v1/admin/devices/{device_id}/revoke", auth=ADMIN, headers={"X-EHA-Admin": "1"}
        ).json()
        second = client.post(
            f"/api/v1/admin/devices/{device_id}/revoke", auth=ADMIN, headers={"X-EHA-Admin": "1"}
        ).json()
        assert first == second
        assert (
            client.post("/api/v1/admin/devices/nope/revoke", auth=ADMIN, headers={"X-EHA-Admin": "1"}).status_code
            == 404
        )

    def test_replayed_report_is_rejected(self, client):
        _, token = enroll(client)
        report = sample_report()
        assert client.post("/api/v1/reports", json=report, headers=bearer(token)).status_code == 202
        replay = client.post("/api/v1/reports", json=report, headers=bearer(token))
        assert replay.status_code == 409

    def test_token_from_one_device_cannot_replay_anothers_report(self, client):
        _, token_a = enroll(client, "WS-A")
        _, token_b = enroll(client, "WS-B")
        report = sample_report(hostname="WS-A")
        assert client.post("/api/v1/reports", json=report, headers=bearer(token_a)).status_code == 202
        assert client.post("/api/v1/reports", json=report, headers=bearer(token_b)).status_code == 409


class TestIngestValidation:
    @pytest.fixture
    def token(self, client):
        return enroll(client)[1]

    def test_accepted_with_compliance_summary(self, client, token):
        report = sample_report(firewall=ok({"enabled": False, "profiles": {"Public": False}}))
        response = client.post("/api/v1/reports", json=report, headers=bearer(token))
        assert response.status_code == 202
        assert response.json() == {"status": "accepted", "compliance": "noncompliant", "failing_rules": ["firewall-on"]}

    @pytest.mark.parametrize(
        ("mutate", "field"),
        [
            (lambda r: r.update(schema_version=2), "schema_version"),
            (lambda r: r.update(report_id="not-a-uuid"), "report_id"),
            (lambda r: r.update(collected_at="2026-12-05T12:00:00"), "collected_at"),  # no timezone
            (lambda r: r.update(extra_field=1), "extra_field"),
            (lambda r: r["checks"].update(bogus={"status": "ok", "data": {}}), "bogus"),
            (lambda r: r["checks"]["disks"]["data"]["volumes"][0].update(free_percent=140), "free_percent"),
            (lambda r: r["checks"]["firewall"].update(status="ok", data=None), "firewall"),
            (lambda r: r["checks"]["firewall"].update(status="unknown"), "firewall"),
            (lambda r: r["checks"]["firewall"].update(status="maybe"), "firewall"),
            (lambda r: r["checks"]["logged_in_users"]["data"].update(users=["u"] * 201), "users"),
            (lambda r: r.update(hostname="x" * 254), "hostname"),
        ],
    )
    def test_schema_violations(self, client, token, mutate, field):
        report = sample_report()
        mutate(report)
        response = client.post("/api/v1/reports", json=report, headers=bearer(token))
        assert response.status_code == 422
        locations = json.dumps([e["loc"] for e in response.json()["detail"]])
        assert field in locations
        assert "input" not in response.json()["detail"][0]

    def test_not_json(self, client, token):
        response = client.post("/api/v1/reports", content=b"{nope", headers=bearer(token))
        assert response.status_code == 422

    def test_unknown_fields_inside_check_data_are_ignored(self, client, token):
        report = sample_report()
        report["checks"]["firewall"]["data"]["future_field"] = "x"
        assert client.post("/api/v1/reports", json=report, headers=bearer(token)).status_code == 202

    def test_payload_size_limit_by_content_length(self, client, token):
        report = sample_report()
        report["checks"]["os"]["data"]["name"] = "x" * 70_000
        response = client.post("/api/v1/reports", json=report, headers=bearer(token))
        assert response.status_code == 413

    def test_payload_size_limit_without_content_length(self, client, token):
        def chunks():
            for _ in range(70):
                yield b"x" * 1024

        response = client.post("/api/v1/reports", content=chunks(), headers=bearer(token))
        assert response.status_code == 413

    def test_bad_content_length(self, client, token):
        response = client.post("/api/v1/reports", content=b"{}", headers={**bearer(token), "Content-Length": "abc"})
        assert response.status_code in (400, 422)

    def test_future_and_too_old_reports(self, client, token):
        future = sample_report(collected_at=NOW + timedelta(minutes=11))
        assert client.post("/api/v1/reports", json=future, headers=bearer(token)).status_code == 422
        skew_ok = sample_report(collected_at=NOW + timedelta(minutes=9))
        assert client.post("/api/v1/reports", json=skew_ok, headers=bearer(token)).status_code == 202
        old = sample_report(collected_at=NOW - timedelta(days=8))
        response = client.post("/api/v1/reports", json=old, headers=bearer(token))
        assert response.status_code == 422
        assert "older than 168 hours" in response.json()["detail"]

    def test_os_family_must_match_enrollment(self, client, token):
        report = sample_report(os_family="linux")
        response = client.post("/api/v1/reports", json=report, headers=bearer(token))
        assert response.status_code == 422

    def test_out_of_order_queued_reports_do_not_replace_latest(self, client, token):
        newest = sample_report(
            collected_at=NOW,
            disks=ok({"volumes": [{"mount": "C:\\", "total_gb": 100, "free_gb": 50, "free_percent": 50}]}),
        )
        older = sample_report(
            collected_at=NOW - timedelta(hours=6),
            disks=ok({"volumes": [{"mount": "C:\\", "total_gb": 100, "free_gb": 5, "free_percent": 5}]}),
        )
        client.post("/api/v1/reports", json=newest, headers=bearer(token))
        client.post("/api/v1/reports", json=older, headers=bearer(token))
        device = client.get("/api/v1/devices", auth=ADMIN).json()[0]
        assert device["state"] == "compliant"

    def test_hostname_change_is_tracked(self, client, token):
        client.post("/api/v1/reports", json=sample_report(hostname="WS-RENAMED"), headers=bearer(token))
        assert client.get("/api/v1/devices", auth=ADMIN).json()[0]["hostname"] == "WS-RENAMED"


class TestAdminAuth:
    @pytest.mark.parametrize("path", ["/", "/api/v1/devices", "/api/v1/exports/noncompliance.csv"])
    def test_requires_credentials(self, client, path):
        assert client.get(path).status_code == 401
        assert client.get(path, auth=("admin", "wrong")).status_code == 401
        assert client.get(path, auth=("root", ADMIN[1])).status_code == 401

    def test_disabled_without_password(self, settings, make_client):
        no_password = make_client(replace(settings, admin_password=""))
        assert no_password.get("/api/v1/devices", auth=("admin", "")).status_code == 503

    def test_enrollment_codes_need_admin(self, client):
        assert client.post("/api/v1/admin/enrollment-codes", json={}).status_code == 401


class TestFleetViews:
    def _fleet(self, client, clock):
        _, healthy = enroll(client, "WS-GOOD")
        client.post("/api/v1/reports", json=sample_report(hostname="WS-GOOD"), headers=bearer(healthy))
        _, bad = enroll(client, "WS-BAD")
        client.post(
            "/api/v1/reports",
            headers=bearer(bad),
            json=sample_report(
                hostname="WS-BAD",
                firewall=ok({"enabled": False, "profiles": {"Public": False}}),
                pending_reboot=ok({"pending": True, "reasons": ["windows-update"]}),
            ),
        )
        _, old = enroll(client, "LT-OLD")
        client.post(
            "/api/v1/reports",
            headers=bearer(old),
            json=sample_report(hostname="LT-OLD", collected_at=NOW - timedelta(hours=30)),
        )
        enroll(client, "WS-NEW")

    def test_device_list_states(self, client, clock):
        self._fleet(client, clock)
        states = {d["hostname"]: d["state"] for d in client.get("/api/v1/devices", auth=ADMIN).json()}
        assert states["WS-GOOD"] == "compliant"
        assert states["WS-BAD"] == "noncompliant"
        assert states["LT-OLD"] == "stale"
        assert states["WS-NEW"] == "pending"

    def test_device_becomes_stale_as_time_passes(self, client, clock):
        _, token = enroll(client)
        client.post("/api/v1/reports", json=sample_report(), headers=bearer(token))
        clock.advance(hours=25)
        assert client.get("/api/v1/devices", auth=ADMIN).json()[0]["state"] == "stale"

    def test_csv_export(self, client, clock):
        self._fleet(client, clock)
        response = client.get("/api/v1/exports/noncompliance.csv", auth=ADMIN)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert 'filename="noncompliance-20261205-1200.csv"' in response.headers["content-disposition"]
        rows = list(csv.DictReader(io.StringIO(response.text)))
        assert [(r["hostname"], r["rule_id"]) for r in rows] == [
            ("WS-BAD", "firewall-on"),
            ("WS-BAD", "no-pending-reboot"),
            ("LT-OLD", "stale-device"),
        ]

    def test_dashboard_pages(self, client, clock):
        self._fleet(client, clock)
        overview = client.get("/", auth=ADMIN)
        assert overview.status_code == 200
        assert "WS-BAD" in overview.text and "Host firewall is on" in overview.text
        assert "default-src 'self'" in overview.headers["content-security-policy"]
        assert overview.headers["x-frame-options"] == "DENY"
        filtered = client.get("/?state=stale&q=old", auth=ADMIN)
        assert "LT-OLD" in filtered.text and "WS-BAD" not in filtered.text

        devices = {d["hostname"]: d["device_id"] for d in client.get("/api/v1/devices", auth=ADMIN).json()}
        detail = client.get(f"/devices/{devices['WS-BAD']}", auth=ADMIN)
        assert detail.status_code == 200
        assert "firewall is off for profile(s): Public" in detail.text
        assert "Set-NetFirewallProfile" in detail.text  # fix guidance
        stale = client.get(f"/devices/{devices['LT-OLD']}", auth=ADMIN)
        assert "has not sent a report" in stale.text
        pending = client.get(f"/devices/{devices['WS-NEW']}", auth=ADMIN)
        assert "No report received yet" in pending.text
        assert client.get("/devices/does-not-exist", auth=ADMIN).status_code == 404

    def test_html_is_escaped(self, client):
        _, token = enroll(client)
        report = sample_report(firewall={"status": "unknown", "data": None, "error": "<script>alert(1)</script>"})
        client.post("/api/v1/reports", json=report, headers=bearer(token))
        device_id = client.get("/api/v1/devices", auth=ADMIN).json()[0]["device_id"]
        page = client.get(f"/devices/{device_id}", auth=ADMIN).text
        assert "<script>alert(1)</script>" not in page
        assert "&lt;script&gt;" in page

    def test_health_and_docs(self, client):
        assert client.get("/healthz").json() == {"status": "ok"}
        docs = client.get("/docs")
        assert docs.status_code == 200
        assert "content-security-policy" not in docs.headers
