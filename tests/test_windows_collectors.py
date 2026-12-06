from __future__ import annotations

import json

import pytest
from helpers import NOW, FakeRunner, fixture_text, make_ctx, ps, windows_runner

from eha_agent.collectors import windows
from eha_agent.collectors.base import run_checks
from eha_agent.commands import CollectorError


def load(name: str):
    return json.loads(fixture_text(f"windows/{name}"))


class TestOs:
    def test_windows_11_includes_ubr_and_display_version(self):
        data = windows.parse_os(load("os_win11.json"))
        assert data == {
            "family": "windows",
            "name": "Windows 11 Pro",
            "version": "23H2",
            "build": "22631.4460",
            "kernel": "10.0.22631",
            "architecture": "64-bit",
        }

    def test_server_without_display_version_falls_back_to_version(self):
        data = windows.parse_os(load("os_server2019.json"))
        assert data["name"] == "Windows Server 2019 Standard"
        assert data["version"] == "10.0.17763"
        assert data["build"] == "17763.6532"

    def test_empty_output_is_an_error(self):
        with pytest.raises(CollectorError):
            windows.parse_os(None)


class TestPendingReboot:
    def test_pending_file_rename_alone_does_not_require_reboot(self):
        data = windows.parse_pending_reboot(load("pending_reboot_none.json"))
        assert data["pending"] is False
        assert data["signals"] == {"pending_file_rename": True}

    def test_windows_update_and_cbs_flags(self):
        data = windows.parse_pending_reboot(load("pending_reboot_wu.json"))
        assert data["pending"] is True
        assert data["reasons"] == ["component-servicing", "windows-update"]

    def test_garbage_is_rejected(self):
        with pytest.raises(CollectorError):
            windows.parse_pending_reboot([1, 2])


class TestHotfixes:
    def test_latest_install_date_wins_and_null_dates_are_skipped(self):
        data = windows.parse_hotfixes(load("hotfix_list.json"))
        assert data["last_installed_at"] == "2026-11-13T00:00:00Z"
        assert data["last_update_id"] == "KB5046633"
        assert data["update_count"] == 4

    def test_single_object_with_ps51_date_wrapper(self):
        # ConvertTo-Json emits a bare object (not an array) for one result.
        data = windows.parse_hotfixes(load("hotfix_single_ps51.json"))
        assert data["last_installed_at"] == "2026-11-13T00:00:00Z"
        assert data["update_count"] == 1

    def test_no_hotfixes(self):
        with pytest.raises(CollectorError, match="no updates"):
            windows.parse_hotfixes(None)

    def test_no_dates_at_all(self):
        with pytest.raises(CollectorError, match="install date"):
            windows.parse_hotfixes([{"HotFixID": "KB1", "InstalledOn": None}])


class TestFirewall:
    def test_numeric_gpo_boolean_from_ps51(self):
        data = windows.parse_firewall(load("firewall_all_on_ps51.json"))
        assert data["enabled"] is True
        assert data["profiles"] == {"Domain": True, "Private": True, "Public": True}

    def test_one_profile_off_means_not_enabled(self):
        data = windows.parse_firewall(load("firewall_public_off.json"))
        assert data["enabled"] is False
        assert data["profiles"]["Public"] is False

    def test_unexpected_value_is_an_error(self):
        with pytest.raises(CollectorError, match="unexpected boolean"):
            windows.parse_firewall([{"Name": "Domain", "Enabled": "NotConfigured"}])

    def test_no_profiles(self):
        with pytest.raises(CollectorError):
            windows.parse_firewall([])


class TestAntivirus:
    def test_defender_active(self):
        data = windows.parse_defender(load("defender_ok.json"), NOW)
        assert data["enabled"] is True
        assert data["signature_updated_at"] == "2026-12-04T06:12:44Z"
        assert data["signature_age_days"] == pytest.approx(1.24, abs=0.01)

    def test_defender_passive_mode_is_not_enabled(self):
        data = windows.parse_defender(load("defender_passive.json"), NOW)
        assert data["enabled"] is False
        assert data["running_mode"] == "Passive Mode"

    def test_ps51_date_format(self):
        data = windows.parse_defender(load("defender_ps51_date.json"), NOW)
        assert data["signature_updated_at"] == "2026-11-27T00:00:00Z"
        assert data["signature_age_days"] == 8.5

    @pytest.mark.parametrize(
        ("state", "enabled", "up_to_date"),
        [
            (397568, True, True),  # 0x061100: Defender on, current
            (393472, False, True),  # 0x060100: Defender off
            (266240, True, True),  # 0x041000: third party on, current
            (266256, True, False),  # 0x041010: third party on, out of date
            (262144, False, True),  # 0x040000: third party off
        ],
    )
    def test_decode_product_state(self, state, enabled, up_to_date):
        assert windows.decode_product_state(state) == (enabled, up_to_date)

    def test_security_center_skips_garbage_entries(self):
        products = windows.parse_security_center([{"displayName": "X", "productState": "n/a"}])
        assert products == []

    def test_active_third_party_beats_passive_defender(self):
        runner = windows_runner(Get_MpComputerStatus=ps("windows/defender_passive.json"))
        data = windows.collect_antivirus(make_ctx(runner))
        assert data["product"] == "SentinelOne Agent"
        assert data["source"] == "SecurityCenter2"

    def test_active_defender_skips_security_center(self):
        runner = windows_runner()
        data = windows.collect_antivirus(make_ctx(runner))
        assert data["product"] == "Microsoft Defender Antivirus"
        assert not any("SecurityCenter2" in " ".join(call) for call in runner.calls)

    def test_defender_missing_on_server_without_security_center(self):
        runner = windows_runner(
            Get_MpComputerStatus=ps(returncode=1, stderr="Get-MpComputerStatus : The term is not recognized"),
            SecurityCenter2=ps(returncode=1, stderr="Invalid namespace"),
        )
        with pytest.raises(CollectorError, match="not recognized"):
            windows.collect_antivirus(make_ctx(runner))

    def test_inactive_defender_reported_when_no_other_product(self):
        runner = windows_runner(
            Get_MpComputerStatus=ps("windows/defender_passive.json"),
            SecurityCenter2=ps(text=""),
        )
        data = windows.collect_antivirus(make_ctx(runner))
        assert data["product"] == "Microsoft Defender Antivirus"
        assert data["enabled"] is False

    def test_outdated_third_party_when_defender_unavailable(self):
        runner = windows_runner(
            Get_MpComputerStatus=ps(returncode=1, stderr="service not running"),
            SecurityCenter2=ps("windows/securitycenter_outdated.json"),
        )
        data = windows.collect_antivirus(make_ctx(runner))
        assert data["product"] == "Contoso Endpoint Protection"
        assert data["signature_up_to_date"] is False

    def test_select_inactive_third_party_when_nothing_else(self):
        product = {"product": "Contoso AV", "enabled": False}
        assert windows.select_antivirus(None, [product]) is product


class TestBitLocker:
    def test_string_enums_and_removable_drives_ignored(self):
        data = windows.parse_bitlocker(load("bitlocker_on.json"))
        assert [v["mount"] for v in data["volumes"]] == ["C:", "D:"]
        assert data["system_volume_encrypted"] is True
        assert data["all_encrypted"] is True

    def test_suspended_protection_with_numeric_enums(self):
        data = windows.parse_bitlocker(load("bitlocker_suspended_numeric.json"))
        volume = data["volumes"][0]
        assert volume["is_system"] is True
        assert volume["protection"] == "Off"
        assert volume["status"] == "FullyEncrypted"
        assert data["system_volume_encrypted"] is False

    def test_numeric_strings_are_mapped(self):
        data = windows.parse_bitlocker([{"MountPoint": "C:", "VolumeType": "0", "ProtectionStatus": "1"}])
        assert data["volumes"][0]["encrypted"] is True

    def test_only_removable_volumes(self):
        with pytest.raises(CollectorError):
            windows.parse_bitlocker([{"MountPoint": "E:", "VolumeType": 3, "ProtectionStatus": 0}])

    def test_no_system_volume_listed(self):
        data = windows.parse_bitlocker([{"MountPoint": "D:", "VolumeType": "Data", "ProtectionStatus": "On"}])
        assert data["system_volume_encrypted"] is None


class TestLocalAdmins:
    def test_get_local_group_member(self):
        data = windows.parse_local_admins(load("local_admins.json"))
        assert [m["name"] for m in data["members"]] == [
            "WS-ACCT-01\\Administrator",
            "CONTOSO\\Domain Admins",
            "AzureAD\\JaneDoe",
        ]
        assert data["members"][1]["kind"] == "group"

    def test_adsi_paths_and_orphaned_sid(self):
        data = windows.parse_adsi_members(load("local_admins_adsi.json"), computer_name="ws-acct-01")
        assert data["members"] == [
            {"name": "WS-ACCT-01\\Administrator", "kind": "unknown", "source": "Local"},
            {"name": "CONTOSO\\Domain Admins", "kind": "unknown", "source": "unknown"},
            {"name": "S-1-5-21-3623811015-3361044348-30300820-1013", "kind": "orphaned-sid", "source": "unknown"},
        ]

    def test_falls_back_to_adsi_when_cmdlet_fails(self):
        runner = windows_runner(
            Get_LocalGroupMember=ps(returncode=1, stderr="Failed to compare two elements in the array."),
        )
        data = windows.collect_local_admins(make_ctx(runner))
        assert data["source"] == "adsi"

    def test_both_methods_failing(self):
        runner = windows_runner(
            Get_LocalGroupMember=ps(returncode=1, stderr="Failed to compare two elements in the array."),
            ADSI=ps(returncode=1, stderr="Access denied"),
        )
        with pytest.raises(CollectorError, match=r"Failed to compare.*ADSI fallback: Access denied"):
            windows.collect_local_admins(make_ctx(runner))


def test_all_windows_collectors_with_recorded_output():
    results = run_checks(windows.CHECKS, make_ctx(windows_runner()))
    assert {name: r["status"] for name, r in results.items()} == dict.fromkeys(windows.CHECKS, "ok")


def test_one_failing_collector_does_not_stop_the_others():
    runner = windows_runner(Get_BitLockerVolume=ps(returncode=1, stderr="Access denied. Run as administrator."))
    results = run_checks(windows.CHECKS, make_ctx(runner))
    assert results["encryption"] == {
        "status": "unknown",
        "data": None,
        "error": "Access denied. Run as administrator.",
    }
    assert results["local_admins"]["status"] == "ok"


def test_powershell_is_called_non_interactively():
    runner = FakeRunner({"Win32_OperatingSystem": ps("windows/os_win11.json")})
    windows.collect_os(make_ctx(runner))
    args = runner.calls[0]
    assert args[:5] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    assert "$ErrorActionPreference = 'Stop'" in args[-1]
