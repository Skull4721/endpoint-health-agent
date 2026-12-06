"""Generic collectors, command running, date parsing and report assembly."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import NOW, FakePsutil, FakeRunner, Partition, Session, Usage, make_ctx, ps, windows_runner

from eha_agent import REPORT_SCHEMA_VERSION, report
from eha_agent.collectors import checks_for, common
from eha_agent.collectors.base import CollectContext, run_checks, to_bool
from eha_agent.commands import CollectorError, SubprocessRunner, as_list, run_powershell_json
from eha_agent.timeutil import age_days, isoformat, parse_datetime

GB = 1024**3


class TestParseDatetime:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("2026-11-13T00:00:00.0000000Z", datetime(2026, 11, 13, tzinfo=UTC)),
            ("2026-11-13T01:00:00+01:00", datetime(2026, 11, 13, tzinfo=UTC)),
            ("2026-11-13 00:00:00", datetime(2026, 11, 13, tzinfo=UTC)),
            ("/Date(1794528000000)/", datetime(2026, 11, 13, tzinfo=UTC)),
            ("\\/Date(1794528000000+0100)\\/", datetime(2026, 11, 13, tzinfo=UTC)),
            ({"value": "/Date(1794528000000)/", "DateTime": "Friday"}, datetime(2026, 11, 13, tzinfo=UTC)),
            (1794528000, datetime(2026, 11, 13, tzinfo=UTC)),
            (None, None),
            ("", None),
        ],
    )
    def test_formats(self, value, expected):
        assert parse_datetime(value) == expected

    @pytest.mark.parametrize("value", [True, ["2026"], "yesterday"])
    def test_rejects_non_timestamps(self, value):
        with pytest.raises(ValueError):
            parse_datetime(value)

    def test_helpers(self):
        assert isoformat(None) is None
        assert isoformat(datetime(2026, 1, 1, tzinfo=UTC)) == "2026-01-01T00:00:00Z"
        assert age_days(None, NOW) is None
        assert age_days(datetime(2026, 12, 4, tzinfo=UTC), NOW) == 1.5


class TestToBool:
    @pytest.mark.parametrize(
        ("value", "expected"), [(True, True), (0, False), (1, True), ("On", True), ("False", False), (None, None)]
    )
    def test_values(self, value, expected):
        assert to_bool(value) is expected

    def test_unknown(self):
        with pytest.raises(CollectorError):
            to_bool({"x": 1})


class TestCommands:
    def test_real_subprocess(self):
        result = SubprocessRunner().run([sys.executable, "-c", "print('hi')"])
        assert result.returncode == 0
        assert result.stdout.strip() == "hi"

    def test_missing_binary(self):
        with pytest.raises(CollectorError, match="command not found"):
            SubprocessRunner().run(["definitely-not-a-real-binary-xyz"])

    def test_timeout(self):
        with pytest.raises(CollectorError, match="timed out"):
            SubprocessRunner().run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.3)

    def test_bom_is_stripped(self):
        script = "import sys; sys.stdout.buffer.write(b'\\xef\\xbb\\xbf{}')"
        result = SubprocessRunner().run([sys.executable, "-c", script])
        assert result.stdout == "{}"

    def test_powershell_json_errors(self):
        runner = FakeRunner({"Get-Thing": ps(text="", returncode=1, stderr="\n  Get-Thing : Access denied\nmore")})
        with pytest.raises(CollectorError, match=r"^Get-Thing : Access denied$"):
            run_powershell_json(runner, "Get-Thing")
        runner = FakeRunner({"Get-Thing": ps(text="WARNING: not json")})
        with pytest.raises(CollectorError, match="invalid JSON"):
            run_powershell_json(runner, "Get-Thing")
        runner = FakeRunner({"Get-Thing": ps(text="", returncode=3)})
        with pytest.raises(CollectorError, match="exited 3"):
            run_powershell_json(runner, "Get-Thing")

    def test_powershell_empty_output_is_none(self):
        assert run_powershell_json(FakeRunner({"Get-Thing": ps(text="  \n")}), "Get-Thing") is None

    def test_as_list(self):
        assert as_list(None) == []
        assert as_list({"a": 1}) == [{"a": 1}]
        assert as_list([1]) == [1]


class TestCommonCollectors:
    def test_uptime(self):
        data = common.collect_uptime(make_ctx(FakeRunner()))
        assert data == {"boot_time": "2026-12-02T06:00:00Z", "uptime_days": 3.25}

    def test_cpu_memory(self):
        data = common.collect_cpu_memory(make_ctx(FakeRunner()))
        assert data == {"cpu_percent": 12.5, "cpu_count": 8, "memory_total_mb": 16384, "memory_percent": 61.3}

    def test_disks_filters_pseudo_and_duplicate_mounts(self):
        psutil = FakePsutil(
            partitions=[
                Partition("overlay", "/", "overlay", "rw"),
                Partition("/dev/sda1", "/data", "ext4", "rw"),
                Partition("/dev/sda1", "/srv/bind", "ext4", "rw,bind"),
                Partition("/dev/loop1", "/snap/core/1", "squashfs", "ro"),
                Partition("tmpfs", "/dev/shm", "tmpfs", "rw"),
                Partition("D:\\", "D:\\", "", "cdrom"),
                Partition("/dev/sdb1", "/media/usb", "vfat", "rw"),
                Partition("/dev/sdc1", "/empty", "ext4", "rw"),
            ],
            usage={
                "/": Usage(100 * GB, 90 * GB, 10 * GB, 90.0),
                "/data": Usage(1000 * GB, 100 * GB, 900 * GB, 10.0),
                "/media/usb": PermissionError("no media"),
                "/empty": Usage(0, 0, 0, 0),
            },
        )
        data = common.collect_disks(make_ctx(FakeRunner(), psutil=psutil))
        assert data["volumes"] == [
            {"mount": "/", "fstype": "overlay", "total_gb": 100.0, "free_gb": 10.0, "free_percent": 10.0},
            {"mount": "/data", "fstype": "ext4", "total_gb": 1000.0, "free_gb": 900.0, "free_percent": 90.0},
        ]

    def test_no_disks(self):
        psutil = FakePsutil(
            partitions=[Partition("/dev/sdb1", "/media/usb", "vfat", "rw")], usage={"/media/usb": OSError("not ready")}
        )
        with pytest.raises(CollectorError, match=r"no disk volumes found.*not ready"):
            common.collect_disks(make_ctx(FakeRunner(), psutil=psutil))

    def test_logged_in_users_are_unique_and_sorted(self):
        psutil = FakePsutil(
            users=[
                Session("zoe", "tty1", None, 0),
                Session("adam", "pts/0", "10.0.0.5", 0),
                Session("zoe", "pts/1", None, 0),
                Session("", "?", None, 0),
            ]
        )
        assert common.collect_logged_in_users(make_ctx(FakeRunner(), psutil=psutil)) == {"users": ["adam", "zoe"]}


class TestRunChecks:
    def test_unexpected_exception_is_contained(self):
        def broken(ctx: CollectContext):
            raise KeyError("Caption")

        results = run_checks({"broken": broken, "fine": lambda ctx: {"x": 1}}, make_ctx(FakeRunner()))
        assert results["broken"]["status"] == "unknown"
        assert "KeyError" in results["broken"]["error"]
        assert results["fine"] == {"status": "ok", "data": {"x": 1}, "error": None}

    def test_checks_for_platforms(self):
        assert list(checks_for("Windows"))[:4] == ["os", "uptime", "cpu_memory", "disks"]
        assert list(checks_for("Linux"))[-1] == "logged_in_users"
        with pytest.raises(ValueError, match="unsupported"):
            checks_for("Darwin")

    def test_read_text_errors(self, tmp_path, monkeypatch):
        ctx = make_ctx(FakeRunner(), tmp_path)
        with pytest.raises(CollectorError, match="file not found"):
            ctx.read_text("/etc/missing")
        (tmp_path / "secret").write_text("x")

        def deny(*args, **kwargs):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(Path, "read_text", deny)
        with pytest.raises(CollectorError, match="permission denied reading /secret"):
            ctx.read_text("/secret")

        def broken(*args, **kwargs):
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(Path, "read_text", broken)
        with pytest.raises(CollectorError, match="could not read /secret"):
            ctx.read_text("/secret")


def test_build_report_envelope():
    built = report.build_report(make_ctx(windows_runner()), "Windows", "WS-ACCT-01", report_id="abc")
    assert built["schema_version"] == REPORT_SCHEMA_VERSION
    assert built["report_id"] == "abc"
    assert built["collected_at"] == "2026-12-05T12:00:00Z"
    assert built["os_family"] == "windows"
    assert set(built["checks"]) == set(checks_for("Windows"))


def test_collect_local_report_on_this_machine():
    """Runs the real collectors against the machine running the tests."""
    import platform

    if platform.system() not in ("Linux", "Windows"):
        pytest.skip("agent supports Linux and Windows only")
    built = report.collect_local_report()
    assert built["checks"]["cpu_memory"]["status"] == "ok"
    assert all(c["status"] in ("ok", "unknown") for c in built["checks"].values())
