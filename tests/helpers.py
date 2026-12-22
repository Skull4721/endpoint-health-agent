from __future__ import annotations

import os
import uuid
from collections import namedtuple
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from eha_agent.collectors.base import CollectContext
from eha_agent.commands import CollectorError, CommandResult
from eha_server.app import create_app
from eha_server.settings import Settings

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
ADMIN = ("admin", "test-admin-password")


def fixture_text(relative: str) -> str:
    return (FIXTURES / relative).read_text(encoding="utf-8")


def ps(relative: str | None = None, *, text: str | None = None, returncode: int = 0, stderr: str = "") -> CommandResult:
    """A recorded PowerShell/command result built from a fixture file."""
    body = text if text is not None else fixture_text(relative) if relative else ""
    return CommandResult(returncode=returncode, stdout=body, stderr=stderr)


@dataclass
class FakeRunner:
    """Returns recorded output for commands whose text contains a registered marker."""

    responses: dict[str, CommandResult | Exception] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)

    def run(self, args: list[str], timeout: float = 20.0) -> CommandResult:
        self.calls.append(args)
        joined = " ".join(args)
        for marker, response in self.responses.items():
            if marker in joined:
                if isinstance(response, Exception):
                    raise response
                return response
        raise CollectorError(f"command not found: {args[0]}")


Partition = namedtuple("Partition", "device mountpoint fstype opts")
Usage = namedtuple("Usage", "total used free percent")
Memory = namedtuple("Memory", "total percent")
Session = namedtuple("Session", "name terminal host started")


class FakePsutil:
    def __init__(
        self,
        partitions: list[Partition] | None = None,
        usage: dict[str, Usage | Exception] | None = None,
        users: list[Session] | None = None,
        boot: datetime = NOW - timedelta(days=3, hours=6),
    ) -> None:
        self.partitions = partitions or [Partition("C:\\", "C:\\", "NTFS", "rw,fixed")]
        self.usage = usage or {"C:\\": Usage(500 * 1024**3, 400 * 1024**3, 100 * 1024**3, 80.0)}
        self._users = users if users is not None else [Session("jdoe", "console", None, 0)]
        self._boot = boot

    def boot_time(self) -> float:
        return self._boot.timestamp()

    def cpu_percent(self, interval: float | None = None) -> float:
        return 12.5

    def cpu_count(self) -> int:
        return 8

    def virtual_memory(self) -> Memory:
        return Memory(16 * 1024**3, 61.3)

    def disk_partitions(self, all: bool = False) -> list[Partition]:
        return self.partitions

    def disk_usage(self, path: str) -> Usage:
        value = self.usage[path]
        if isinstance(value, Exception):
            raise value
        return value

    def users(self) -> list[Session]:
        return self._users


def make_ctx(runner: FakeRunner, root: Path | None = None, psutil: Any = None) -> CollectContext:
    return CollectContext(
        runner=runner,
        now=NOW,
        root=root or Path("/nonexistent-root"),
        psutil=psutil or FakePsutil(),
        kernel_release="6.8.0-49-generic",
        local_tz=UTC,
    )


def windows_runner(**overrides: CommandResult | Exception) -> FakeRunner:
    """A healthy Windows machine; override any probe by its cmdlet marker."""
    responses: dict[str, CommandResult | Exception] = {
        "Win32_OperatingSystem": ps("windows/os_win11.json"),
        "RebootPending": ps("windows/pending_reboot_none.json"),
        "Get-HotFix": ps("windows/hotfix_list.json"),
        "Get-NetFirewallProfile": ps("windows/firewall_all_on_ps51.json"),
        "Get-MpComputerStatus": ps("windows/defender_ok.json"),
        "IWSCProductList": ps("windows/securitycenter_sentinelone.json"),
        "Get-BitLockerVolume": ps("windows/bitlocker_on.json"),
        "Get-LocalGroupMember": ps("windows/local_admins.json"),
        "ADSI": ps("windows/local_admins_adsi.json"),
    }
    responses.update({k.replace("_", "-"): v for k, v in overrides.items()})
    return FakeRunner(responses)


# ----------------------------------------------------------------------- server


class MutableClock:
    def __init__(self, start: datetime = NOW) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: float) -> None:
        self.current += timedelta(**kwargs)


def _test_postgres_url(value: str) -> str:
    url = make_url(value)
    if url.drivername != "postgresql+psycopg" or not (url.database or "").endswith("_test") or url.query:
        raise ValueError("TEST_DATABASE_URL must use postgresql+psycopg, a dedicated *_test DB and no options")
    return value


@pytest.fixture
def db_url(tmp_path: Path):
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        yield f"sqlite:///{tmp_path / 'test.db'}"
        return
    url = make_url(_test_postgres_url(value))
    schema = "eha_test_" + uuid.uuid4().hex
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(CreateSchema(schema))
        try:
            # Only this new schema is visible. Never drop pre-existing application tables.
            isolated = url.update_query_dict({"options": f"-csearch_path={schema}"})
            yield isolated.render_as_string(hide_password=False)
        finally:
            with engine.begin() as connection:
                connection.execute(DropSchema(schema, cascade=True))
    finally:
        engine.dispose()


@pytest.fixture
def settings(db_url: str) -> Settings:
    return Settings(database_url=db_url, admin_username=ADMIN[0], admin_password=ADMIN[1], max_report_bytes=64 * 1024)


@pytest.fixture
def clock() -> MutableClock:
    return MutableClock()


@pytest.fixture
def client(settings: Settings, clock: MutableClock):
    app = create_app(settings, clock=clock)
    with TestClient(app) as test_client:
        yield test_client
    app.state.eha.db.engine.dispose()


@pytest.fixture
def make_client(clock: MutableClock):
    """Build a client with custom settings (e.g. no admin password)."""
    apps = []

    def build(custom: Settings) -> TestClient:
        app = create_app(custom, clock=clock)
        apps.append(app)
        return TestClient(app)

    yield build
    for app in apps:
        app.state.eha.db.engine.dispose()


def enroll(client: TestClient, hostname: str = "WS-ACCT-01", os_family: str = "windows") -> tuple[str, str]:
    code = client.post(
        "/api/v1/admin/enrollment-codes", auth=ADMIN, headers={"X-EHA-Admin": "1"}, json={"label": hostname}
    )
    assert code.status_code == 201, code.text
    response = client.post(
        "/api/v1/enroll",
        json={"enrollment_code": code.json()["code"], "hostname": hostname, "os_family": os_family},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return body["device_id"], body["device_token"]


def sample_report(
    hostname: str = "WS-ACCT-01",
    collected_at: datetime = NOW,
    os_family: str = "windows",
    **check_overrides: Any,
) -> dict[str, Any]:
    """A compliant Windows report in the agent's wire format."""
    checks: dict[str, Any] = {
        "os": {
            "status": "ok",
            "error": None,
            "data": {"family": os_family, "name": "Windows 11 Pro", "version": "23H2", "build": "22631.4460"},
        },
        "uptime": {"status": "ok", "error": None, "data": {"boot_time": "2026-12-02T08:00:00Z", "uptime_days": 3.2}},
        "cpu_memory": {
            "status": "ok",
            "error": None,
            "data": {"cpu_percent": 12.5, "cpu_count": 8, "memory_total_mb": 16384, "memory_percent": 55},
        },
        "disks": {
            "status": "ok",
            "error": None,
            "data": {
                "volumes": [
                    {"mount": "C:\\", "fstype": "NTFS", "total_gb": 476.3, "free_gb": 200.0, "free_percent": 42.0}
                ]
            },
        },
        "pending_reboot": {"status": "ok", "error": None, "data": {"pending": False, "reasons": []}},
        "patches": {
            "status": "ok",
            "error": None,
            "data": {"last_installed_at": "2026-11-20T00:00:00Z", "last_update_id": "KB5046633"},
        },
        "firewall": {
            "status": "ok",
            "error": None,
            "data": {"enabled": True, "profiles": {"Domain": True, "Private": True, "Public": True}},
        },
        "antivirus": {
            "status": "ok",
            "error": None,
            "data": {
                "product": "Microsoft Defender Antivirus",
                "enabled": True,
                "realtime_enabled": True,
                "signature_updated_at": "2026-12-05T02:00:00Z",
                "signature_age_days": 0.4,
            },
        },
        "encryption": {
            "status": "ok",
            "error": None,
            "data": {
                "backend": "bitlocker",
                "system_volume_encrypted": True,
                "all_encrypted": True,
                "volumes": [{"mount": "C:", "is_system": True, "encrypted": True, "protection": "On"}],
            },
        },
        "local_admins": {
            "status": "ok",
            "error": None,
            "data": {
                "members": [
                    {"name": f"{hostname}\\Administrator", "kind": "user", "source": "Local"},
                    {"name": "CONTOSO\\Domain Admins", "kind": "group", "source": "ActiveDirectory"},
                ]
            },
        },
        "logged_in_users": {"status": "ok", "error": None, "data": {"users": ["jdoe"]}},
    }
    for name, value in check_overrides.items():
        checks[name] = value
    return {
        "schema_version": 1,
        "report_id": str(uuid.uuid4()),
        "agent_version": "0.1.0",
        "collected_at": collected_at.isoformat().replace("+00:00", "Z"),
        "hostname": hostname,
        "os_family": os_family,
        "checks": checks,
    }


def ok(data: dict[str, Any]) -> dict[str, Any]:
    return {"status": "ok", "data": data, "error": None}


def unknown(error: str = "boom") -> dict[str, Any]:
    return {"status": "unknown", "data": None, "error": error}


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
