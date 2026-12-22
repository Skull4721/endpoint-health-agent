from __future__ import annotations

from pathlib import Path

import pytest
from helpers import NOW, ok, sample_report, unknown

from eha_server.policy import Outcome, PolicyError, Severity, evaluate, load_policy

POLICY = load_policy((Path(__file__).parent.parent / "config" / "policy.yaml").read_text(encoding="utf-8"))


def result(report: dict, rule_id: str):
    evaluation = evaluate(POLICY, report, NOW)
    return next(r for r in evaluation.results if r.rule_id == rule_id)


def test_shipped_policy_loads():
    assert POLICY.stale_after_hours == 24
    assert {r.type for r in POLICY.rules} >= {
        "disk_free_percent",
        "av_signature_age",
        "firewall_enabled",
        "patch_age",
        "encryption",
        "local_admins",
    }
    assert all(r.fix for r in POLICY.rules)


def test_healthy_report_is_compliant():
    evaluation = evaluate(POLICY, sample_report(), NOW)
    assert evaluation.compliant
    assert evaluation.worst_severity is None
    assert not evaluation.warnings
    # Linux-only admin rule is skipped for Windows devices.
    assert "local-admins-linux" not in {r.rule_id for r in evaluation.results}


class TestRules:
    def test_disk_free(self):
        report = sample_report(
            disks=ok(
                {
                    "volumes": [
                        {"mount": "C:\\", "total_gb": 476, "free_gb": 40, "free_percent": 8.4},
                        {"mount": "D:\\", "total_gb": 1000, "free_gb": 500, "free_percent": 50},
                    ]
                }
            )
        )
        r = result(report, "disk-free-15")
        assert r.outcome is Outcome.FAIL
        assert r.reason == "C:\\ has 8.4% free (40 GB); minimum is 15%"
        assert r.severity is Severity.MEDIUM

    def test_disk_exactly_at_threshold_passes(self):
        report = sample_report(
            disks=ok({"volumes": [{"mount": "/", "total_gb": 100, "free_gb": 15, "free_percent": 15.0}]})
        )
        assert result(report, "disk-free-15").outcome is Outcome.PASS

    def test_av_signatures_age_uses_evaluation_time(self):
        report = sample_report(
            antivirus=ok(
                {
                    "product": "Microsoft Defender Antivirus",
                    "enabled": True,
                    "signature_updated_at": "2026-12-01T00:00:00Z",
                }
            )
        )
        r = result(report, "av-signatures-current")
        assert r.outcome is Outcome.FAIL
        assert "4.5 days old" in r.reason

    def test_av_signatures_vendor_flag(self):
        current = sample_report(antivirus=ok({"product": "SentinelOne", "enabled": True, "signature_up_to_date": True}))
        stale = sample_report(antivirus=ok({"product": "SentinelOne", "enabled": True, "signature_up_to_date": False}))
        unknown_age = sample_report(antivirus=ok({"product": "SentinelOne", "enabled": True}))
        assert result(current, "av-signatures-current").outcome is Outcome.PASS
        assert result(stale, "av-signatures-current").outcome is Outcome.FAIL
        assert result(unknown_age, "av-signatures-current").outcome is Outcome.UNKNOWN

    def test_no_antivirus(self):
        report = sample_report(antivirus=ok({"product": None, "enabled": False}))
        assert result(report, "antivirus-active").reason == "no antivirus product detected"
        assert result(report, "av-signatures-current").outcome is Outcome.NOT_APPLICABLE

    def test_antivirus_inactive_and_realtime_off(self):
        passive = sample_report(
            antivirus=ok({"product": "Microsoft Defender Antivirus", "enabled": False, "running_mode": "Passive Mode"})
        )
        assert "(running mode: Passive Mode)" in result(passive, "antivirus-active").reason
        no_rtp = sample_report(antivirus=ok({"product": "Defender", "enabled": True, "realtime_enabled": False}))
        assert result(no_rtp, "antivirus-active").reason == "Defender real-time protection is off"

    def test_firewall_profile_off(self):
        report = sample_report(firewall=ok({"enabled": False, "profiles": {"Domain": True, "Public": False}}))
        assert result(report, "firewall-on").reason == "firewall is off for profile(s): Public"
        assert result(report, "firewall-on").severity is Severity.CRITICAL

    def test_linux_firewall_off(self):
        report = sample_report(
            os_family="linux",
            hostname="web01",
            firewall=ok({"enabled": False, "profiles": {"ufw": False, "nftables": False}}),
        )
        assert result(report, "firewall-on").reason == "no active host firewall found (checked ufw, nftables)"

    def test_patch_age(self):
        report = sample_report(patches=ok({"last_installed_at": "2026-10-01T00:00:00Z", "last_update_id": "KB1"}))
        r = result(report, "patched-30-days")
        assert r.outcome is Outcome.FAIL
        assert r.reason == "last update installed 66 days ago (KB1); maximum is 30"
        missing_date = sample_report(patches=ok({"last_installed_at": None}))
        assert result(missing_date, "patched-30-days").outcome is Outcome.UNKNOWN

    def test_bitlocker_suspended(self):
        report = sample_report(
            encryption=ok(
                {
                    "system_volume_encrypted": False,
                    "all_encrypted": False,
                    "volumes": [
                        {
                            "mount": "C:",
                            "is_system": True,
                            "encrypted": False,
                            "protection": "Off",
                            "status": "FullyEncrypted",
                        },
                    ],
                }
            )
        )
        assert result(report, "disk-encrypted").reason == "not encrypted: C: (protection Off, FullyEncrypted)"

    def test_encryption_without_system_volume(self):
        report = sample_report(
            encryption=ok({"all_encrypted": True, "volumes": [{"mount": "D:", "is_system": False, "encrypted": True}]})
        )
        assert result(report, "disk-encrypted").outcome is Outcome.UNKNOWN

    def test_local_admins_hostname_placeholder_and_unexpected(self):
        report = sample_report(
            hostname="ws-acct-01.contoso.local",
            local_admins=ok(
                {
                    "members": [
                        {"name": "WS-ACCT-01\\Administrator"},
                        {"name": "contoso\\domain admins"},
                        {"name": "CONTOSO\\jsmith"},
                        {"name": "S-1-5-21-1-2-3-1013"},
                    ]
                }
            ),
        )
        r = result(report, "local-admins-windows")
        assert r.outcome is Outcome.FAIL
        assert r.reason == "unexpected administrator(s): CONTOSO\\jsmith, S-1-5-21-1-2-3-1013"

    def test_linux_admins(self):
        report = sample_report(
            os_family="linux", hostname="web01", local_admins=ok({"members": [{"name": "root"}, {"name": "itadmin"}]})
        )
        assert result(report, "local-admins-linux").outcome is Outcome.PASS

    def test_pending_reboot_and_uptime(self):
        report = sample_report(pending_reboot=ok({"pending": True, "reasons": []}), uptime=ok({"uptime_days": 45.2}))
        assert result(report, "no-pending-reboot").reason == "reboot pending (unspecified)"
        assert result(report, "uptime-30-days").reason == "up for 45 days without a restart; maximum is 30"


class TestUnknownHandling:
    def test_unknown_check_is_a_warning_by_default(self):
        report = sample_report(encryption=unknown("Access denied"))
        evaluation = evaluate(POLICY, report, NOW)
        assert evaluation.compliant
        assert [w.reason for w in evaluation.warnings] == ["could not read encryption: Access denied"]

    def test_missing_firewall_fails_shipped_policy(self):
        report = sample_report()
        del report["checks"]["firewall"]
        assert result(report, "firewall-on").outcome is Outcome.FAIL
        assert "the agent did not report 'firewall'" in result(report, "firewall-on").reason

    def test_on_unknown_fail(self):
        policy = load_policy("""
rules:
  - id: fw
    title: Firewall
    type: firewall_enabled
    severity: high
    on_unknown: fail
""")
        evaluation = evaluate(policy, sample_report(firewall=unknown("timed out")), NOW)
        assert not evaluation.compliant
        assert evaluation.failing[0].reason == "could not be verified: could not read firewall: timed out"


def test_failing_sorted_by_severity():
    report = sample_report(
        pending_reboot=ok({"pending": True, "reasons": ["windows-update"]}),
        firewall=ok({"enabled": False, "profiles": {"Public": False}}),
        disks=ok({"volumes": [{"mount": "C:\\", "total_gb": 1, "free_gb": 0.05, "free_percent": 5}]}),
    )
    evaluation = evaluate(POLICY, report, NOW)
    assert [r.rule_id for r in evaluation.failing] == ["firewall-on", "disk-free-15", "no-pending-reboot"]
    assert evaluation.worst_severity is Severity.CRITICAL


class TestPolicyValidation:
    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("rules: [", "not valid YAML"),
            ("rules: []", "rules"),
            ("rules:\n  - {id: a, title: A, type: nope, severity: high}", "unknown rule type 'nope'"),
            ("rules:\n  - {id: a, title: A, type: firewall_enabled, severity: urgent}", "severity"),
            (
                "rules:\n  - {id: a, title: A, type: disk_free_percent, severity: low, params: {min_percent: 150}}",
                "invalid params",
            ),
            (
                "rules:\n  - {id: a, title: A, type: disk_free_percent, severity: low, params: {min: 5}}",
                "invalid params",
            ),
            (
                "rules:\n  - {id: a, title: A, type: pending_reboot, severity: low}\n"
                "  - {id: a, title: B, type: pending_reboot, severity: low}",
                "duplicate rule id",
            ),
            ("rules:\n  - {id: 'Bad Id', title: A, type: pending_reboot, severity: low}", "rules.0.id"),
            (
                "stale_after_hours: 0\nrules:\n  - {id: a, title: A, type: pending_reboot, severity: low}",
                "stale_after_hours",
            ),
            ("rules:\n  - {id: a, title: A, type: pending_reboot, severity: low, colour: red}", "colour"),
        ],
    )
    def test_invalid_policies(self, text, message):
        with pytest.raises(PolicyError, match=message):
            load_policy(text)

    def test_rule_lookup(self):
        assert POLICY.rule("firewall-on").severity is Severity.CRITICAL
        assert POLICY.rule("nope") is None


def test_fix_guidance_is_per_os():
    windows = result(sample_report(firewall=ok({"enabled": False, "profiles": {}})), "firewall-on")
    linux = result(
        sample_report(os_family="linux", hostname="web01", firewall=ok({"enabled": False, "profiles": {}})),
        "firewall-on",
    )
    assert "Set-NetFirewallProfile" in windows.fix and "ufw" not in windows.fix
    assert "ufw enable" in linux.fix and "Set-NetFirewallProfile" not in linux.fix
    policy = load_policy("rules:\n  - {id: a, title: A, type: pending_reboot, severity: low, fix: {windows: W}}")
    assert (
        evaluate(policy, sample_report(os_family="linux", hostname="x", pending_reboot=ok({"pending": True})), NOW)
        .results[0]
        .fix
        == ""
    )
