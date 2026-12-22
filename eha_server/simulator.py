"""Demo fleet simulator: enrolls fake devices and sends realistic report history.

It goes through the public HTTP API exactly like real agents (enrollment code,
device token, report ingest), so a demo also exercises the real code paths.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from eha_agent.timeutil import isoformat

from .models import Device, Report


@dataclass(frozen=True)
class SimDevice:
    hostname: str
    os_family: str
    os_name: str
    os_version: str
    build: str | None = None
    issues: frozenset[str] = field(default_factory=frozenset)
    stale_hours: float = 0  # how long ago the device stopped reporting


def _win(hostname: str, *issues: str, server: bool = False, stale: float = 0, home: bool = False) -> SimDevice:
    if server:
        return SimDevice(
            hostname, "windows", "Windows Server 2022 Standard", "21H2", "20348.2849", frozenset(issues), stale
        )
    name = "Windows 11 Home" if home else "Windows 11 Pro"
    return SimDevice(hostname, "windows", name, "23H2", "22631.4460", frozenset(issues), stale)


def _lin(hostname: str, distro: str, *issues: str, stale: float = 0) -> SimDevice:
    names = {
        "ubuntu": ("Ubuntu 24.04.1 LTS", "24.04"),
        "fedora": ("Fedora Linux 41 (Workstation Edition)", "41"),
        "rhel": ("Red Hat Enterprise Linux 9.4 (Plow)", "9.4"),
    }
    name, version = names[distro]
    return SimDevice(hostname, "linux", name, version, None, frozenset({distro, *issues}), stale)


DEMO_FLEET: list[SimDevice] = [
    _win("WS-FRONTDESK-01"),
    _win("WS-FRONTDESK-02", "pending_reboot"),
    _win("LT-SALES-01", "low_disk"),
    _win("LT-SALES-02", "old_signatures"),
    _win("LT-SALES-03", "firewall_public_off"),
    _win("WS-ACCT-01", "unpatched", "long_uptime"),
    _win("WS-ACCT-02"),
    _win("LT-MGR-01", "bitlocker_suspended"),
    _win("WS-RECEPTION-01", "extra_admin"),
    _win("WS-LAB-01", "orphaned_sid", "old_signatures"),
    _win("WS-LAB-02", home=True),
    _win("LT-FIELD-01", stale=74),
    _win("LT-FIELD-02", "unpatched", stale=31),
    _win("WS-ACCT-03", "third_party_av"),
    _win("SRV-FILE-01", server=True),
    _win("SRV-PRINT-01", "defender_off", "pending_reboot", server=True),
    _win("WS-SHOP-01"),
    _lin("lnx-web-01", "ubuntu"),
    _lin("lnx-web-02", "ubuntu", "no_firewall"),
    _lin("lnx-db-01", "rhel", "unpatched"),
    _lin("lnx-build-01", "ubuntu", "extra_sudo"),
    _lin("lnx-dev-01", "fedora"),
    _lin("lnx-dev-02", "fedora", "no_luks"),
    _lin("lnx-mon-01", "ubuntu", "cloud_root"),
    _lin("lnx-backup-01", "rhel", stale=98),
]


def _ok(data: dict[str, Any]) -> dict[str, Any]:
    return {"status": "ok", "data": data, "error": None}


def _unknown(error: str) -> dict[str, Any]:
    return {"status": "unknown", "data": None, "error": error}


@dataclass
class DeviceBaseline:
    """Per-device values that stay stable across its report history."""

    disk_free: float
    memory_total_mb: int
    memory_base: float
    boot_offset_days: float


def baseline_for(device: SimDevice, rng: random.Random) -> DeviceBaseline:
    return DeviceBaseline(
        disk_free=rng.uniform(32, 68),
        memory_total_mb=rng.choice([8192, 16384, 16384, 32768]),
        memory_base=rng.uniform(35, 65),
        boot_offset_days=rng.uniform(0.5, 5),
    )


def make_report(
    device: SimDevice, base: DeviceBaseline, at: datetime, progress: float, now: datetime, rng: random.Random
) -> dict[str, Any]:
    """Build one report for ``device`` collected at ``at``. ``progress`` runs 0..1 over the history."""
    issues = device.issues
    windows = device.os_family == "windows"

    disk_free = 22 - 14 * progress if "low_disk" in issues else base.disk_free - 3 * progress
    volumes = [
        {
            "mount": "C:\\" if windows else "/",
            "fstype": "NTFS" if windows else "ext4",
            "total_gb": 476.3 if windows else 98.3,
        }
    ]
    if windows and device.os_name.startswith("Windows Server"):
        volumes.append({"mount": "D:\\", "fstype": "NTFS", "total_gb": 1862.9})
    for volume in volumes:
        free = disk_free if volume is volumes[0] else base.disk_free + 10
        volume["free_percent"] = round(max(free + rng.uniform(-0.4, 0.4), 1), 1)
        volume["free_gb"] = round(volume["total_gb"] * volume["free_percent"] / 100, 2)

    uptime_days = 41 + progress * 5 if "long_uptime" in issues else base.boot_offset_days + (progress * 5) % 6
    patch_age = 47 if "unpatched" in issues else 9
    patched_at = now - timedelta(days=patch_age)

    kernel = f"10.0.{(device.build or '').split('.')[0]}" if windows else "6.8.0-48-generic"
    checks: dict[str, Any] = {
        "os": _ok(
            {
                "family": device.os_family,
                "name": device.os_name,
                "version": device.os_version,
                "build": device.build,
                "kernel": kernel,
            }
        ),
        "uptime": _ok({"boot_time": isoformat(at - timedelta(days=uptime_days)), "uptime_days": round(uptime_days, 2)}),
        "cpu_memory": _ok(
            {
                "cpu_percent": round(rng.uniform(2, 55), 1),
                "cpu_count": 8,
                "memory_total_mb": base.memory_total_mb,
                "memory_percent": round(min(base.memory_base + rng.uniform(-8, 12), 97), 1),
            }
        ),
        "disks": _ok({"volumes": volumes}),
        "logged_in_users": _ok(
            {
                "users": []
                if device.os_name.startswith("Windows Server") or not windows
                else [rng.choice(["ana.garcia", "ben.ortiz", "chris.lee", "dana.kim"])]
            }
        ),
    }

    if windows:
        checks.update(_windows_checks(device, at, now, patched_at, rng))
    else:
        checks.update(_linux_checks(device, at, now, patched_at, rng))

    return {
        "schema_version": 1,
        "report_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
        "agent_version": "0.1.0",
        "collected_at": isoformat(at),
        "hostname": device.hostname,
        "os_family": device.os_family,
        "checks": checks,
    }


def _windows_checks(
    device: SimDevice, at: datetime, now: datetime, patched_at: datetime, rng: random.Random
) -> dict[str, Any]:
    issues = device.issues
    host = device.hostname
    checks: dict[str, Any] = {}
    reboot = "pending_reboot" in issues
    checks["pending_reboot"] = _ok(
        {"pending": reboot, "reasons": ["windows-update"] if reboot else [], "signals": {"pending_file_rename": reboot}}
    )
    checks["patches"] = _ok(
        {
            "last_installed_at": isoformat(min(patched_at, at)),
            "last_update_id": "KB5046633",
            "update_count": 14,
            "source": "Get-HotFix",
        }
    )
    profiles = {"Domain": True, "Private": True, "Public": "firewall_public_off" not in issues}
    checks["firewall"] = _ok({"enabled": all(profiles.values()), "profiles": profiles, "backend": "windows-firewall"})

    if "third_party_av" in issues:
        checks["antivirus"] = _ok(
            {
                "product": "SentinelOne Agent",
                "enabled": True,
                "realtime_enabled": True,
                "signature_up_to_date": True,
                "source": "simulated vendor telemetry",
            }
        )
    else:
        if "old_signatures" in issues:
            updated = now - timedelta(days=6.5)
            updated = min(updated, at - timedelta(hours=2))
        else:
            updated = at - timedelta(hours=rng.uniform(2, 20))
        enabled = "defender_off" not in issues
        checks["antivirus"] = _ok(
            {
                "product": "Microsoft Defender Antivirus",
                "enabled": enabled,
                "realtime_enabled": enabled,
                "running_mode": "Normal",
                "signature_version": "1.421.360.0",
                "signature_updated_at": isoformat(updated),
                "signature_age_days": round((at - updated).total_seconds() / 86400, 2),
                "source": "Get-MpComputerStatus",
            }
        )

    if device.os_name.startswith("Windows 11 Home"):
        checks["encryption"] = _unknown("The term 'Get-BitLockerVolume' is not recognized as a name of a cmdlet")
    else:
        suspended = "bitlocker_suspended" in issues
        checks["encryption"] = _ok(
            {
                "backend": "bitlocker",
                "system_volume_encrypted": not suspended,
                "all_encrypted": not suspended,
                "volumes": [
                    {
                        "mount": "C:",
                        "is_system": True,
                        "encrypted": not suspended,
                        "protection": "Off" if suspended else "On",
                        "status": "FullyEncrypted",
                        "method": "XtsAes128",
                    }
                ],
            }
        )

    members = [
        {"name": f"{host}\\Administrator", "kind": "user", "source": "Local"},
        {"name": "CONTOSO\\Domain Admins", "kind": "group", "source": "ActiveDirectory"},
    ]
    if "extra_admin" in issues:
        members.append({"name": "CONTOSO\\jsmith", "kind": "user", "source": "ActiveDirectory"})
    if "orphaned_sid" in issues:
        orphan = "S-1-5-21-3623811015-3361044348-30300820-1013"
        members.append({"name": orphan, "kind": "orphaned-sid", "source": "unknown"})
        checks["local_admins"] = _ok({"members": members, "source": "adsi"})
    else:
        checks["local_admins"] = _ok({"members": members, "source": "Get-LocalGroupMember"})
    return checks


def _linux_checks(
    device: SimDevice, at: datetime, now: datetime, patched_at: datetime, rng: random.Random
) -> dict[str, Any]:
    issues = device.issues
    checks: dict[str, Any] = {}
    debian = "ubuntu" in issues
    checks["pending_reboot"] = _ok({"pending": False, "reasons": [], "packages": []})
    checks["patches"] = _ok(
        {
            "last_installed_at": isoformat(min(patched_at, at)),
            "last_update_id": None,
            "update_count": None,
            "source": "apt-history" if debian else "dnf-history",
        }
    )
    backend = "ufw" if debian else "firewalld"
    on = "no_firewall" not in issues
    checks["firewall"] = _ok({"enabled": on, "backend": backend, "profiles": {backend: on}})
    checks["antivirus"] = _ok({"product": None, "enabled": False, "source": "none-found"})
    if "cloud_root" in issues:
        checks["encryption"] = _unknown("root filesystem is not a block device (container or network root)")
    else:
        encrypted = "no_luks" not in issues
        checks["encryption"] = _ok(
            {
                "backend": "luks",
                "system_volume_encrypted": encrypted,
                "all_encrypted": encrypted,
                "volumes": [
                    {
                        "mount": "/",
                        "is_system": True,
                        "encrypted": encrypted,
                        "device": "dm_crypt-0" if encrypted else "nvme0n1p3",
                    }
                ],
            }
        )
    members = [
        {"name": "root", "kind": "user", "source": "uid0"},
        {"name": "itadmin", "kind": "user", "source": "group:sudo" if debian else "group:wheel"},
    ]
    if "extra_sudo" in issues:
        members.append({"name": "contractor", "kind": "user", "source": "group:sudo"})
    checks["local_admins"] = _ok({"members": members, "source": "group-file"})
    return checks


def align_demo_timestamps(session: Session) -> None:
    """Make check-in and enrollment times look like a fleet that reported in real time.

    The simulator uploads days of history in a few seconds, so every report has
    ``received_at`` = now. Real agents send each report right after collecting it.
    This shifts the receive/enroll timestamps to match; it is only used by the demo.
    """
    for device in session.scalars(select(Device)):
        reports = list(session.scalars(select(Report).where(Report.device_id == device.id)))
        if not reports:
            continue
        for report in reports:
            report.received_at = report.collected_at + timedelta(seconds=2)
        device.last_seen_at = max(r.received_at for r in reports)
        device.enrolled_at = min(r.collected_at for r in reports) - timedelta(minutes=5)
    session.commit()


@dataclass
class SimulationResult:
    devices: int = 0
    reports: int = 0
    rejected: list[str] = field(default_factory=list)


def simulate(
    client: httpx.Client,
    admin_auth: tuple[str, str],
    now: datetime,
    fleet: list[SimDevice] | None = None,
    days: float = 5,
    interval_hours: float = 6,
    seed: int = 7,
    max_age_hours: float = 160,
) -> SimulationResult:
    """Enroll every device in ``fleet`` and post its report history through the API."""
    rng = random.Random(seed)  # noqa: S311 - deterministic demo data, not security
    result = SimulationResult()
    steps = int(days * 24 / interval_hours)
    for device in fleet or DEMO_FLEET:
        code = client.post(
            "/api/v1/admin/enrollment-codes",
            auth=admin_auth,
            headers={"X-EHA-Admin": "1"},
            json={"label": f"demo {device.hostname}", "ttl_hours": 1},
        )
        code.raise_for_status()
        enrolled = client.post(
            "/api/v1/enroll",
            json={"enrollment_code": code.json()["code"], "hostname": device.hostname, "os_family": device.os_family},
        )
        enrolled.raise_for_status()
        token = enrolled.json()["device_token"]
        result.devices += 1

        base = baseline_for(device, rng)
        end = now - timedelta(hours=device.stale_hours) - timedelta(minutes=rng.uniform(1, 50))
        for step in range(steps + 1):
            at = end - timedelta(hours=interval_hours * (steps - step))
            if at < now - timedelta(hours=max_age_hours):
                continue  # the server rejects reports older than its age limit
            report = make_report(device, base, at, step / steps if steps else 1.0, now, rng)
            response = client.post("/api/v1/reports", json=report, headers={"Authorization": f"Bearer {token}"})
            if response.status_code == 202:
                result.reports += 1
            else:
                result.rejected.append(f"{device.hostname} {response.status_code} {response.text[:200]}")
    return result
