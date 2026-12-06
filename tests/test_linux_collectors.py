from __future__ import annotations

import gzip
import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from helpers import NOW, FakeRunner, fixture_text, make_ctx, ps

from eha_agent.collectors import linux
from eha_agent.collectors.base import run_checks
from eha_agent.commands import CollectorError


def write(root: Path, path: str, text: str = "") -> Path:
    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


@pytest.fixture
def debian_root(tmp_path: Path) -> Path:
    write(tmp_path, "/etc/os-release", fixture_text("linux/os-release-ubuntu"))
    write(tmp_path, "/var/lib/dpkg/status", "Package: bash\n")
    write(tmp_path, "/var/log/apt/history.log", fixture_text("linux/apt-history.log"))
    write(tmp_path, "/etc/passwd", fixture_text("linux/passwd"))
    return tmp_path


def linux_runner(**overrides) -> FakeRunner:
    responses = {
        "ufw status": ps("linux/ufw-active.txt"),
        "firewall-cmd": ps(text="not running\n", returncode=252),
        "nft list ruleset": ps("linux/nft-input-drop.txt"),
        "lsblk": ps("linux/lsblk-lvm-on-luks.json"),
        "getent group": ps("linux/getent-group.txt", returncode=2),
        "dnf history": ps("linux/dnf-history-list.txt"),
        "systemctl is-active": ps(text="active\ninactive\n", returncode=0),
    }
    responses.update(overrides)
    return FakeRunner(responses)


class TestOsRelease:
    def test_ubuntu(self):
        data = linux.parse_os_release(fixture_text("linux/os-release-ubuntu"), "6.8.0-49-generic")
        assert data == {
            "family": "linux",
            "name": "Ubuntu 24.04.1 LTS",
            "version": "24.04",
            "build": None,
            "kernel": "6.8.0-49-generic",
            "distro_id": "ubuntu",
        }

    def test_rhel_with_comments_and_quotes(self):
        data = linux.parse_os_release(fixture_text("linux/os-release-rhel"), "")
        assert data["name"] == "Red Hat Enterprise Linux 9.4 (Plow)"
        assert data["distro_id"] == "rhel"
        assert data["kernel"] is None

    def test_unbalanced_quote_does_not_crash(self):
        data = linux.parse_os_release('NAME="Broken\nVERSION_ID=1\n', "")
        assert data["name"] == "Broken"

    def test_missing_name(self):
        with pytest.raises(CollectorError):
            linux.parse_os_release("ID=foo\n", "")

    def test_collect_prefers_etc_then_usr_lib(self, tmp_path):
        write(tmp_path, "/usr/lib/os-release", 'NAME="Fallback"\n')
        assert linux.collect_os(make_ctx(FakeRunner(), tmp_path))["name"] == "Fallback"

    def test_collect_without_os_release(self, tmp_path):
        with pytest.raises(CollectorError, match="not found"):
            linux.collect_os(make_ctx(FakeRunner(), tmp_path))


class TestPendingReboot:
    def test_debian_flag_file_with_packages(self, debian_root):
        write(debian_root, "/var/run/reboot-required", "*** System restart required ***\n")
        write(debian_root, "/var/run/reboot-required.pkgs", "linux-image-6.8.0-49-generic\nlibc6\nlibc6\n")
        data = linux.collect_pending_reboot(make_ctx(FakeRunner(), debian_root))
        assert data == {
            "pending": True,
            "reasons": ["reboot-required"],
            "packages": ["libc6", "linux-image-6.8.0-49-generic"],
        }

    def test_debian_without_flag(self, debian_root):
        assert linux.collect_pending_reboot(make_ctx(FakeRunner(), debian_root))["pending"] is False

    def test_rhel_needs_restarting(self, tmp_path):
        runner = FakeRunner({"needs-restarting": ps("linux/needs-restarting-reboot.txt", returncode=1)})
        data = linux.collect_pending_reboot(make_ctx(runner, tmp_path))
        assert data == {"pending": True, "reasons": ["needs-restarting"], "packages": ["kernel", "systemd"]}

    def test_rhel_no_reboot(self):
        assert linux.parse_needs_restarting(0, "No core libraries have been updated")["pending"] is False

    def test_rhel_tool_error(self):
        with pytest.raises(CollectorError):
            linux.parse_needs_restarting(2, "")

    def test_rhel_tool_missing(self, tmp_path):
        with pytest.raises(CollectorError, match="not found"):
            linux.collect_pending_reboot(make_ctx(FakeRunner(), tmp_path))


class TestPatches:
    def test_apt_history_ignores_install_only_transactions(self):
        latest = linux.parse_apt_history(fixture_text("linux/apt-history.log"), UTC)
        assert latest == datetime(2026, 11, 20, 14, 4, 55, tzinfo=UTC)

    def test_apt_history_uses_local_time(self):
        eastern = timezone(timedelta(hours=-5))
        latest = linux.parse_apt_history(fixture_text("linux/apt-history.log"), eastern)
        assert latest == datetime(2026, 11, 20, 19, 4, 55, tzinfo=UTC)

    def test_apt_block_without_end_date_uses_start(self):
        text = "Start-Date: 2026-11-01  10:00:00\nUpgrade: a (1, 2)\n"
        assert linux.parse_apt_history(text, UTC) == datetime(2026, 11, 1, 10, tzinfo=UTC)

    def test_apt_history_with_no_upgrades(self):
        assert linux.parse_apt_history("Start-Date: 2026-11-01  10:00:00\nInstall: x\n", UTC) is None

    def test_collect_reads_rotated_gzip_log(self, debian_root):
        write(debian_root, "/var/log/apt/history.log", "")
        rotated = debian_root / "var/log/apt/history.log.1.gz"
        with gzip.open(rotated, "wt", encoding="utf-8") as handle:
            handle.write(fixture_text("linux/apt-history.log"))
        data = linux.collect_patches(make_ctx(FakeRunner(), debian_root))
        assert data["last_installed_at"] == "2026-11-20T14:04:55Z"
        assert data["source"] == "apt-history"
        assert data["age_days"] == pytest.approx(14.91, abs=0.01)

    def test_collect_debian_without_history(self, debian_root):
        write(debian_root, "/var/log/apt/history.log", "")
        with pytest.raises(CollectorError, match="no package upgrades"):
            linux.collect_patches(make_ctx(FakeRunner(), debian_root))

    def test_dnf4_table(self):
        latest = linux.parse_dnf_history(fixture_text("linux/dnf-history-list.txt"), UTC)
        assert latest == datetime(2026, 11, 18, 3, 0, tzinfo=UTC)

    def test_dnf5_table(self):
        latest = linux.parse_dnf_history(fixture_text("linux/dnf5-history-list.txt"), UTC)
        assert latest == datetime(2026, 11, 21, 2, 30, 11, tzinfo=UTC)

    def test_collect_rhel(self, tmp_path):
        data = linux.collect_patches(make_ctx(linux_runner(), tmp_path))
        assert data["source"] == "dnf-history"
        assert data["last_installed_at"] == "2026-11-18T03:00:00Z"

    def test_collect_rhel_dnf_failure(self, tmp_path):
        runner = linux_runner(**{"dnf history": ps(text="", returncode=1, stderr="Error: permission")})
        with pytest.raises(CollectorError, match="dnf history failed"):
            linux.collect_patches(make_ctx(runner, tmp_path))

    def test_collect_rhel_no_upgrades(self, tmp_path):
        runner = linux_runner(**{"dnf history": ps(text="ID | Command line | Date and time | Action(s)\n")})
        with pytest.raises(CollectorError, match="no upgrades"):
            linux.collect_patches(make_ctx(runner, tmp_path))


class TestFirewall:
    def test_ufw_states(self):
        assert linux.parse_ufw_status(0, fixture_text("linux/ufw-active.txt"), "") is True
        assert linux.parse_ufw_status(0, fixture_text("linux/ufw-inactive.txt"), "") is False
        assert linux.parse_ufw_status(1, "", "something else") is None

    def test_ufw_needs_root(self):
        with pytest.raises(CollectorError, match="root"):
            linux.parse_ufw_status(1, "", "ERROR: You need to be root to run this script")

    def test_firewalld_states(self):
        assert linux.parse_firewalld_state(0, "running\n") is True
        assert linux.parse_firewalld_state(252, "not running\n") is False
        assert linux.parse_firewalld_state(1, "") is None

    @pytest.mark.parametrize(
        ("fixture", "expected"),
        [
            ("nft-input-drop.txt", True),
            ("nft-input-reject-rule.txt", True),
            ("nft-docker-only.txt", False),  # Docker's FORWARD rules do not protect the host
        ],
    )
    def test_nft_ruleset(self, fixture, expected):
        assert linux.parse_nft_ruleset(fixture_text(f"linux/{fixture}")) is expected

    def test_empty_nft_ruleset(self):
        assert linux.parse_nft_ruleset("") is False

    def test_ufw_active_wins(self):
        data = linux.collect_firewall(make_ctx(linux_runner()))
        assert data["enabled"] is True
        assert data["backend"] == "ufw"

    def test_nothing_active(self):
        runner = linux_runner(**{"ufw status": ps("linux/ufw-inactive.txt"), "nft list ruleset": ps(text="")})
        data = linux.collect_firewall(make_ctx(runner))
        assert data == {
            "enabled": False,
            "backend": "ufw,firewalld,nftables",
            "profiles": {"ufw": False, "firewalld": False, "nftables": False},
        }

    def test_only_nft_available_as_non_root(self):
        runner = FakeRunner({"nft list ruleset": ps(text="", returncode=1, stderr="Operation not permitted")})
        with pytest.raises(CollectorError, match="Operation not permitted"):
            linux.collect_firewall(make_ctx(runner))

    def test_ufw_root_error_is_recorded_but_others_decide(self):
        runner = linux_runner(**{"ufw status": ps(text="", returncode=1, stderr="You need to be root")})
        data = linux.collect_firewall(make_ctx(runner))
        assert data["backend"] == "nftables"


class TestAntivirus:
    def test_no_clamav(self, tmp_path):
        data = linux.collect_antivirus(make_ctx(linux_runner(), tmp_path))
        assert data["product"] is None
        assert data["enabled"] is False

    def test_clamav_signature_age_from_newest_database(self, tmp_path):
        old = write(tmp_path, "/var/lib/clamav/main.cvd")
        new = write(tmp_path, "/var/lib/clamav/daily.cld")
        stamp = (NOW - timedelta(days=2)).timestamp()
        os.utime(old, (stamp - 86400 * 30, stamp - 86400 * 30))
        os.utime(new, (stamp, stamp))
        data = linux.collect_antivirus(make_ctx(linux_runner(), tmp_path))
        assert data["product"] == "ClamAV"
        assert data["enabled"] is True
        assert data["signature_age_days"] == 2.0

    def test_clamav_daemon_inactive(self, tmp_path):
        write(tmp_path, "/var/lib/clamav/daily.cvd")
        runner = linux_runner(**{"systemctl is-active": ps(text="inactive\ninactive\n", returncode=3)})
        assert linux.collect_antivirus(make_ctx(runner, tmp_path))["enabled"] is False


class TestEncryption:
    def test_lvm_on_luks(self):
        data = linux.parse_lsblk(fixture_text("linux/lsblk-lvm-on-luks.json"))
        assert data["system_volume_encrypted"] is True
        assert [v["mount"] for v in data["volumes"]] == ["/"]  # /boot, swap and snaps ignored

    def test_new_lsblk_mountpoints_array(self):
        data = linux.parse_lsblk(fixture_text("linux/lsblk-plain-mountpoints.json"))
        mounts = {v["mount"]: v["encrypted"] for v in data["volumes"]}
        assert mounts == {"/": False, "/srv/data": False, "/var/lib/backups": False, "/mnt/backup": True}
        assert data["system_volume_encrypted"] is False
        assert data["all_encrypted"] is False

    def test_container_root(self):
        with pytest.raises(CollectorError, match="not a block device"):
            linux.parse_lsblk(fixture_text("linux/lsblk-container.json"))

    def test_invalid_json(self):
        with pytest.raises(CollectorError, match="invalid JSON"):
            linux.parse_lsblk("lsblk: unknown column")

    def test_collect_lsblk_failure(self):
        runner = linux_runner(lsblk=ps(text="", returncode=1, stderr="lsblk: failed to access sysfs"))
        with pytest.raises(CollectorError, match="lsblk failed"):
            linux.collect_encryption(make_ctx(runner))


class TestAdmins:
    def test_uid0_and_sudo_members(self):
        data = linux.parse_admins(fixture_text("linux/getent-group.txt"), fixture_text("linux/passwd"))
        assert data["members"] == [
            {"name": "root", "kind": "user", "source": "uid0"},
            {"name": "toor", "kind": "user", "source": "uid0"},
            {"name": "itadmin", "kind": "user", "source": "group:sudo"},
            {"name": "contractor", "kind": "user", "source": "group:sudo"},
        ]

    def test_ignores_unrelated_groups_and_duplicates(self):
        data = linux.parse_admins("wheel:x:10:root,ops\ndocker:x:999:dev\n", "root:x:0:0::/root:/bin/sh\n")
        assert [m["name"] for m in data["members"]] == ["root", "ops"]

    def test_getent_hard_failure(self, debian_root):
        runner = linux_runner(**{"getent group": ps(text="", returncode=1)})
        with pytest.raises(CollectorError, match="getent failed"):
            linux.collect_local_admins(make_ctx(runner, debian_root))


def test_full_debian_run_with_recorded_output(debian_root):
    results = run_checks(linux.CHECKS, make_ctx(linux_runner(), debian_root))
    assert {name: r["status"] for name, r in results.items()} == dict.fromkeys(linux.CHECKS, "ok")
    assert results["patches"]["data"]["last_installed_at"] == "2026-11-20T14:04:55Z"
