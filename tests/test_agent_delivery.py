"""Offline queue, retry/backoff, HTTP transport and the agent CLI."""

from __future__ import annotations

import io
import json
import os
import sys
import urllib.error
from datetime import timedelta
from pathlib import Path

import pytest
from helpers import NOW

from eha_agent import cli
from eha_agent.config import AgentConfig
from eha_agent.outbox import Outbox
from eha_agent.sender import BackoffState, Sender, compute_backoff
from eha_agent.transport import HttpTransport, Response, TransportError, validate_server_url


def report(n: int) -> dict:
    return {"report_id": f"00000000-0000-4000-8000-{n:012d}", "n": n}


class TestOutbox:
    def test_oldest_first_and_bounded(self, tmp_path):
        outbox = Outbox(tmp_path / "q", max_items=3)
        dropped = [outbox.enqueue(report(i)) for i in range(5)]
        assert dropped == [0, 0, 0, 1, 1]
        assert [item.payload["n"] for item in outbox.pending()] == [2, 3, 4]

    def test_remove_and_len(self, tmp_path):
        outbox = Outbox(tmp_path, max_items=5)
        outbox.enqueue(report(1))
        item = outbox.pending()[0]
        outbox.remove(item)
        assert len(outbox) == 0

    def test_corrupt_file_is_discarded(self, tmp_path):
        outbox = Outbox(tmp_path, max_items=5)
        outbox.enqueue(report(1))
        (tmp_path / "report-00000000000000000000-0000-bad.json").write_text("{truncated")
        assert [i.payload["n"] for i in outbox.pending()] == [1]
        assert len(outbox) == 1

    def test_files_are_private_and_no_temp_files_left(self, tmp_path):
        outbox = Outbox(tmp_path, max_items=5)
        outbox.enqueue(report(1))
        files = list(tmp_path.iterdir())
        assert len(files) == 1
        if os.name == "posix":
            assert files[0].stat().st_mode & 0o077 == 0

    def test_missing_directory_is_empty(self, tmp_path):
        assert Outbox(tmp_path / "nope").pending() == []

    def test_invalid_bound(self, tmp_path):
        with pytest.raises(ValueError):
            Outbox(tmp_path, max_items=0)


class TestBackoff:
    def test_compute_backoff_grows_and_caps(self):
        top = [compute_backoff(n, base=60, cap=600, rand=lambda: 1.0) for n in range(0, 7)]
        assert top == [0.0, 60, 120, 240, 480, 600, 600]
        assert compute_backoff(3, base=60, cap=600, rand=lambda: 0.0) == 120  # half of 240

    def test_state_roundtrip_and_corrupt_file(self, tmp_path):
        path = tmp_path / "state.json"
        BackoffState(3, NOW).save(path)
        assert BackoffState.load(path) == BackoffState(3, NOW)
        path.write_text("not json")
        assert BackoffState.load(path) == BackoffState()


class FakeTransport:
    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.posted: list[dict] = []

    def post(self, path, payload, token=None):
        assert path == "/api/v1/reports"
        assert token == "tok"
        self.posted.append(payload)
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, Exception):
            raise outcome
        if outcome == 202:
            return Response(202, {"status": "accepted"})
        if outcome == 409:
            return Response(409, {"detail": "report already received"})
        return Response(outcome, {"detail": "x"})


def make_sender(tmp_path: Path, transport, items: int = 2, **kwargs) -> tuple[Sender, Outbox, list[float]]:
    outbox = Outbox(tmp_path / "q", max_items=10)
    for i in range(items):
        outbox.enqueue(report(i))
    sleeps: list[float] = []
    sender = Sender(
        outbox,
        transport,
        "tok",
        tmp_path / "q" / "backoff.json",
        backoff_base=900,
        backoff_cap=3600,
        sleep=sleeps.append,
        rand=lambda: 1.0,
        **kwargs,
    )
    return sender, outbox, sleeps


class TestSender:
    def test_all_delivered(self, tmp_path):
        sender, _outbox, sleeps = make_sender(tmp_path, FakeTransport(202))
        result = sender.flush(NOW)
        assert (result.sent, result.remaining, result.ok) == (2, 0, True)
        assert sleeps == []

    def test_duplicate_is_treated_as_delivered(self, tmp_path):
        sender, _outbox, _ = make_sender(tmp_path, FakeTransport(409, 202))
        result = sender.flush(NOW)
        assert (result.duplicates, result.sent, result.remaining) == (1, 1, 0)

    def test_invalid_report_is_dropped_not_retried(self, tmp_path):
        sender, _outbox, _ = make_sender(tmp_path, FakeTransport(422, 202))
        result = sender.flush(NOW)
        assert result.rejected == 1
        assert result.rejections[0].startswith("422")
        assert result.remaining == 0

    def test_server_down_keeps_queue_and_sets_backoff(self, tmp_path):
        transport = FakeTransport(TransportError("connection refused"))
        sender, _outbox, sleeps = make_sender(tmp_path, transport)
        result = sender.flush(NOW)
        assert result.error == "server unreachable: connection refused"
        assert result.remaining == 2
        assert len(transport.posted) == 3  # retried within the run
        assert sleeps == [2.0, 4.0]
        state = BackoffState.load(tmp_path / "q" / "backoff.json")
        assert state.failures == 1
        assert state.next_attempt_at == NOW + timedelta(seconds=900)

    def test_runs_inside_backoff_window_skip_sending(self, tmp_path):
        transport = FakeTransport(TransportError("down"))
        sender, _outbox, _ = make_sender(tmp_path, transport)
        sender.flush(NOW)
        posted = len(transport.posted)
        result = sender.flush(NOW + timedelta(minutes=5))
        assert result.skipped_until == NOW + timedelta(seconds=900)
        assert len(transport.posted) == posted
        assert not result.ok

    def test_backoff_doubles_then_resets_after_success(self, tmp_path):
        transport = FakeTransport(TransportError("down"))
        sender, _, _ = make_sender(tmp_path, transport)
        sender.flush(NOW)
        sender.flush(NOW + timedelta(seconds=901))
        state = BackoffState.load(tmp_path / "q" / "backoff.json")
        assert state.failures == 2
        assert state.next_attempt_at == NOW + timedelta(seconds=901 + 1800)
        transport.outcomes = [202]
        result = sender.flush(NOW, force=True)
        assert result.ok
        assert BackoffState.load(tmp_path / "q" / "backoff.json") == BackoffState()

    def test_transient_5xx_recovers_within_run(self, tmp_path):
        sender, _, sleeps = make_sender(tmp_path, FakeTransport(503, 202), items=1)
        result = sender.flush(NOW)
        assert result.sent == 1
        assert sleeps == [2.0]

    def test_persistent_5xx(self, tmp_path):
        sender, _, _ = make_sender(tmp_path, FakeTransport(500), items=1)
        result = sender.flush(NOW)
        assert result.error == "server error 500"
        assert result.remaining == 1

    def test_revoked_token_stops_and_keeps_reports(self, tmp_path):
        transport = FakeTransport(401)
        sender, _, sleeps = make_sender(tmp_path, transport)
        result = sender.flush(NOW)
        assert "re-enroll" in result.error
        assert result.remaining == 2
        assert len(transport.posted) == 1
        assert sleeps == []

    def test_requires_at_least_one_attempt(self, tmp_path):
        with pytest.raises(ValueError):
            make_sender(tmp_path, FakeTransport(202), attempts_per_run=0)


class TestTransport:
    @pytest.mark.parametrize(
        "url", ["https://health.example.com", "http://localhost:8112", "http://127.0.0.1:8112/", "http://[::1]:80"]
    )
    def test_allowed_urls(self, url):
        assert validate_server_url(url) == url.rstrip("/")

    @pytest.mark.parametrize("url", ["http://health.example.com", "ftp://x", "file:///etc/passwd", "https://"])
    def test_rejected_urls(self, url):
        with pytest.raises(ValueError):
            validate_server_url(url)

    def test_post_success_and_http_errors(self, monkeypatch):
        captured = {}

        class FakeResponse(io.BytesIO):
            status = 202

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(self, request, timeout):
            captured["auth"] = request.get_header("Authorization")
            captured["body"] = json.loads(request.data)
            return FakeResponse(b'{"status": "accepted"}')

        monkeypatch.setattr("urllib.request.OpenerDirector.open", fake_urlopen)
        transport = HttpTransport("https://health.example.com")
        response = transport.post("/api/v1/reports", {"a": 1}, token="tok")
        assert response == Response(202, {"status": "accepted"})
        assert captured == {"auth": "Bearer tok", "body": {"a": 1}}

        def http_error(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 409, "Conflict", {}, io.BytesIO(b"<html>"))

        monkeypatch.setattr("urllib.request.OpenerDirector.open", http_error)
        assert transport.post("/x", {}) == Response(409, {"raw": "<html>"})

        def list_body(self, request, timeout):
            return FakeResponse(b"[1]")

        monkeypatch.setattr("urllib.request.OpenerDirector.open", list_body)
        assert transport.post("/x", {}).body == {"value": [1]}

    def test_network_error(self, monkeypatch):
        def refuse(self, request, timeout):
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

        monkeypatch.setattr("urllib.request.OpenerDirector.open", refuse)
        with pytest.raises(TransportError, match="Connection refused"):
            HttpTransport("https://health.example.com").post("/x", {})


class TestAgentCli:
    def test_collect_prints_json(self, monkeypatch, capsys):
        monkeypatch.setattr(cli, "collect_local_report", lambda: {"report_id": "r1"})
        assert cli.main(["collect"]) == 0
        assert json.loads(capsys.readouterr().out) == {"report_id": "r1"}

    def test_enroll_writes_private_config(self, monkeypatch, tmp_path, capsys):
        class Enrolling:
            def __init__(self, url, ca_bundle=None):
                self.base_url = url

            def post(self, path, payload, token=None):
                assert payload["enrollment_code"] == "ABCD-EFGH"
                return Response(201, {"device_id": "dev-1", "device_token": "eha_secret"})

        monkeypatch.setattr(cli, "HttpTransport", Enrolling)
        monkeypatch.setattr(sys, "stdin", io.StringIO(" ABCD-EFGH "))
        config_path = tmp_path / "etc" / "agent.json"
        code = cli.main(
            [
                "enroll",
                "--server",
                "https://h.example",
                "--code-stdin",
                "--config",
                str(config_path),
                "--queue-dir",
                str(tmp_path / "q"),
            ]
        )
        assert code == 0
        saved = AgentConfig.load(config_path)
        assert (saved.device_id, saved.device_token) == ("dev-1", "eha_secret")
        if os.name == "posix":
            assert config_path.stat().st_mode & 0o077 == 0
        assert "eha_secret" not in capsys.readouterr().out

    @pytest.mark.parametrize(
        ("outcome", "message"),
        [(Response(403, {"detail": "enrollment code is invalid"}), "403"), (TransportError("refused"), "unreachable")],
    )
    def test_enroll_failures(self, monkeypatch, tmp_path, capsys, outcome, message):
        class Failing:
            def __init__(self, url, ca_bundle=None):
                self.base_url = url

            def post(self, path, payload, token=None):
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

        monkeypatch.setattr(cli, "HttpTransport", Failing)
        monkeypatch.setattr(sys, "stdin", io.StringIO("ABCD-EFGH"))
        code = cli.main(["enroll", "--server", "https://h.example", "--code-stdin", "--config", str(tmp_path / "a")])
        assert code == cli.EXIT_ENROLL_FAILED
        assert message in capsys.readouterr().err

    def _config(self, tmp_path) -> Path:
        path = tmp_path / "agent.json"
        AgentConfig(
            server_url="https://h.example", device_id="d", device_token="tok", queue_dir=str(tmp_path / "q")
        ).save(path)
        return path

    def test_run_queues_and_sends(self, monkeypatch, tmp_path, capsys):
        sent = []

        class Accepting:
            def __init__(self, url, timeout=15, ca_bundle=None):
                pass

            def post(self, path, payload, token=None):
                sent.append(payload)
                return Response(202, {"status": "accepted"})

        monkeypatch.setattr(cli, "HttpTransport", Accepting)
        monkeypatch.setattr(cli, "collect_local_report", lambda now: {"report_id": "r-1", "collected_at": str(now)})
        assert cli.main(["run", "--config", str(self._config(tmp_path))]) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["sent"] == 1 and summary["queued"] == 0
        assert sent[0]["report_id"] == "r-1"

    def test_run_revoked_token_exit_code(self, monkeypatch, tmp_path, capsys):
        class Revoked:
            def __init__(self, url, timeout=15, ca_bundle=None):
                pass

            def post(self, path, payload, token=None):
                return Response(401, {"detail": "invalid or revoked device token"})

        monkeypatch.setattr(cli, "HttpTransport", Revoked)
        monkeypatch.setattr(cli, "collect_local_report", lambda now: {"report_id": "r-1"})
        assert cli.main(["run", "--config", str(self._config(tmp_path))]) == cli.EXIT_AUTH

    def test_run_rejected_report_is_logged(self, monkeypatch, tmp_path, capsys, caplog):
        class Rejecting:
            def __init__(self, url, timeout=15, ca_bundle=None):
                pass

            def post(self, path, payload, token=None):
                return Response(422, {"detail": "bad"})

        monkeypatch.setattr(cli, "HttpTransport", Rejecting)
        monkeypatch.setattr(cli, "collect_local_report", lambda now: {"report_id": "r-1"})
        assert cli.main(["run", "--config", str(self._config(tmp_path))]) == cli.EXIT_REJECTED
        assert "report rejected by server" in caplog.text

    def test_run_without_config(self, tmp_path):
        with pytest.raises(SystemExit, match="config not found"):
            cli.main(["run", "--config", str(tmp_path / "missing.json")])
