"""Windows collectors.

Each collector runs one PowerShell snippet that ends in ``ConvertTo-Json`` and
hands the parsed value to a pure ``parse_*`` function. Dates are formatted as
ISO 8601 UTC inside PowerShell, and enums are cast to strings, so the output is
the same on Windows PowerShell 5.1 and PowerShell 7. The parsers still accept the
5.1 defaults ("/Date(ms)/" timestamps, numeric enums, 1/0 booleans) because
those show up when people paste output from their own scripts into fixtures.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..commands import CollectorError, as_list, run_powershell_json
from ..timeutil import age_days, isoformat, parse_datetime
from .base import CheckData, CollectContext, Collector, to_bool

# --------------------------------------------------------------------------- OS

OS_SCRIPT = r"""
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[pscustomobject]@{
  Caption = $os.Caption; Version = $os.Version; BuildNumber = $os.BuildNumber
  UBR = $cv.UBR; DisplayVersion = $cv.DisplayVersion; OSArchitecture = $os.OSArchitecture
} | ConvertTo-Json -Compress
"""


def parse_os(raw: Any) -> CheckData:
    if not isinstance(raw, dict) or not raw.get("Caption"):
        raise CollectorError("Win32_OperatingSystem returned no data")
    name = str(raw["Caption"]).strip()
    if name.startswith("Microsoft "):
        name = name[len("Microsoft ") :]
    build = str(raw.get("BuildNumber") or "")
    if raw.get("UBR") not in (None, ""):
        build = f"{build}.{raw['UBR']}"
    return {
        "family": "windows",
        "name": name,
        "version": raw.get("DisplayVersion") or raw.get("Version"),
        "build": build or None,
        "kernel": raw.get("Version"),
        "architecture": raw.get("OSArchitecture"),
    }


def collect_os(ctx: CollectContext) -> CheckData:
    return parse_os(run_powershell_json(ctx.runner, OS_SCRIPT))


# --------------------------------------------------------------- pending reboot

PENDING_REBOOT_SCRIPT = r"""
$cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
  -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
[pscustomobject]@{
  ComponentBasedServicing = $cbs; WindowsUpdate = $wu; PendingFileRename = ($null -ne $sm)
} | ConvertTo-Json -Compress
"""


def parse_pending_reboot(raw: Any) -> CheckData:
    if not isinstance(raw, dict):
        raise CollectorError("pending reboot probe returned no data")
    cbs = bool(to_bool(raw.get("ComponentBasedServicing")))
    wu = bool(to_bool(raw.get("WindowsUpdate")))
    file_rename = bool(to_bool(raw.get("PendingFileRename")))
    reasons = [label for flag, label in ((cbs, "component-servicing"), (wu, "windows-update")) if flag]
    # PendingFileRenameOperations is set by many installers and AV products and
    # often lingers, so it is reported but does not by itself mean "reboot now".
    return {
        "pending": bool(reasons),
        "reasons": reasons,
        "signals": {"pending_file_rename": file_rename},
    }


def collect_pending_reboot(ctx: CollectContext) -> CheckData:
    return parse_pending_reboot(run_powershell_json(ctx.runner, PENDING_REBOOT_SCRIPT))


# ---------------------------------------------------------------------- patches

HOTFIX_SCRIPT = r"""
@(Get-HotFix | Select-Object HotFixID, Description,
  @{ n = 'InstalledOn'; e = { if ($_.InstalledOn) { $_.InstalledOn.ToUniversalTime().ToString('o') } } }
) | ConvertTo-Json -Compress
"""


def parse_hotfixes(raw: Any) -> CheckData:
    entries = as_list(raw)
    if not entries:
        raise CollectorError("Get-HotFix returned no updates")
    latest_at = None
    latest_id = None
    for entry in entries:
        installed = parse_datetime(entry.get("InstalledOn"))
        if installed is not None and (latest_at is None or installed > latest_at):
            latest_at, latest_id = installed, entry.get("HotFixID")
    if latest_at is None:
        raise CollectorError("no hotfix has an install date")
    return {
        "last_installed_at": isoformat(latest_at),
        "last_update_id": latest_id,
        "update_count": len(entries),
        "source": "Get-HotFix",
    }


def collect_patches(ctx: CollectContext) -> CheckData:
    return parse_hotfixes(run_powershell_json(ctx.runner, HOTFIX_SCRIPT, timeout=60))


# --------------------------------------------------------------------- firewall

FIREWALL_SCRIPT = (
    "@(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled) | ConvertTo-Json -Compress"
)


def parse_firewall(raw: Any) -> CheckData:
    profiles: dict[str, bool] = {}
    for entry in as_list(raw):
        value = entry.get("Enabled")
        if isinstance(value, int | float) and value not in (0, 1):
            raise CollectorError("unexpected boolean for firewall profile")
        enabled = to_bool(value)
        profiles[str(entry.get("Name"))] = bool(enabled)
    if not {"Domain", "Private", "Public"}.issubset(profiles):
        raise CollectorError("Get-NetFirewallProfile did not return all three profiles")
    return {
        # A laptop moves between networks, so every profile has to be on.
        "enabled": all(profiles.values()),
        "profiles": profiles,
        "backend": "windows-firewall",
    }


def collect_firewall(ctx: CollectContext) -> CheckData:
    return parse_firewall(run_powershell_json(ctx.runner, FIREWALL_SCRIPT))


# -------------------------------------------------------------------- antivirus

DEFENDER_SCRIPT = r"""
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled,
  @{ n = 'AMRunningMode'; e = { "$($_.AMRunningMode)" } }, AntivirusSignatureVersion,
  @{ n = 'AntivirusSignatureLastUpdated'; e = { $_.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } },
  AntivirusSignatureAge | ConvertTo-Json -Compress
"""

SECURITY_CENTER_SCRIPT = r"""
# IWSCProductList, WSC_SECURITY_PROVIDER_ANTIVIRUS
$type = [Type]::GetTypeFromCLSID([Guid]'17072F7B-9ABE-4A74-A261-1EB76B55107A')
$list = [Activator]::CreateInstance($type)
[void]$list.Initialize(4)
@(for ($i=0; $i -lt $list.Count; $i++) {
    $item = $list.Item($i)
    [PSCustomObject]@{name=$item.ProductName; state=$item.ProductState; signatures=$item.SignatureStatus}
}) | ConvertTo-Json -Compress
"""


def parse_defender(raw: Any, now: datetime) -> CheckData:
    if not isinstance(raw, dict):
        raise CollectorError("Get-MpComputerStatus returned no data")
    updated = parse_datetime(raw.get("AntivirusSignatureLastUpdated"))
    running_mode = str(raw.get("AMRunningMode") or "Normal")
    service = to_bool(raw.get("AMServiceEnabled"))
    av = to_bool(raw.get("AntivirusEnabled"))
    return {
        "product": "Microsoft Defender Antivirus",
        "enabled": bool(service and av) and "passive" not in running_mode.lower(),
        "realtime_enabled": to_bool(raw.get("RealTimeProtectionEnabled")),
        "running_mode": running_mode,
        "signature_version": raw.get("AntivirusSignatureVersion"),
        "signature_updated_at": isoformat(updated),
        "signature_age_days": age_days(updated, now),
        "signature_up_to_date": None,
        "source": "Get-MpComputerStatus",
    }


def parse_security_center(raw: Any) -> list[CheckData]:
    """Interpret documented WSC_SECURITY_PRODUCT_STATE and WSC_SECURITY_SIGNATURE_STATUS values."""
    products = []
    for entry in as_list(raw):
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        state, signatures = entry.get("state"), entry.get("signatures")
        if type(state) is not int or state not in {0, 1, 2, 3}:
            continue
        up_to_date = signatures == 1 if type(signatures) is int and signatures in (0, 1) else None
        products.append(
            {
                "product": str(entry["name"]),
                "enabled": state == 0,
                # Windows product state does not independently verify real-time protection.
                "realtime_enabled": None,
                "signature_up_to_date": up_to_date,
                "source": "IWSCProductList",
            }
        )
    return products


def select_antivirus(defender: CheckData | None, third_party: list[CheckData]) -> CheckData:
    """Pick the antivirus that is actually protecting the machine.

    Defender drops into passive mode when another product is registered, so an
    active third-party product wins over a passive Defender.
    """
    if defender and defender["enabled"]:
        return defender
    others = [p for p in third_party if "defender" not in p["product"].lower()]
    active = [p for p in others if p["enabled"]]
    if active:
        return active[0]
    if defender:
        return defender
    if others:
        return others[0]
    raise CollectorError("no antivirus product found")


def collect_antivirus(ctx: CollectContext) -> CheckData:
    defender: CheckData | None = None
    defender_error: str | None = None
    try:
        defender = parse_defender(run_powershell_json(ctx.runner, DEFENDER_SCRIPT), ctx.now)
    except CollectorError as exc:
        defender_error = str(exc)
    if defender and defender["enabled"]:
        return defender
    try:
        # Security Center may be unavailable on Windows Server.
        third_party = parse_security_center(run_powershell_json(ctx.runner, SECURITY_CENTER_SCRIPT))
    except CollectorError:
        third_party = []
    try:
        return select_antivirus(defender, third_party)
    except CollectorError as exc:
        raise CollectorError(defender_error or str(exc)) from exc


# ------------------------------------------------------------------- encryption

BITLOCKER_SCRIPT = r"""
@(Get-BitLockerVolume | Select-Object MountPoint,
  @{ n = 'VolumeType'; e = { "$($_.VolumeType)" } },
  @{ n = 'ProtectionStatus'; e = { "$($_.ProtectionStatus)" } },
  @{ n = 'VolumeStatus'; e = { "$($_.VolumeStatus)" } },
  EncryptionPercentage,
  @{ n = 'EncryptionMethod'; e = { "$($_.EncryptionMethod)" } }
) | ConvertTo-Json -Compress
"""

_VOLUME_TYPES = {0: "OperatingSystem", 1: "Data", 2: "FixedData", 3: "Removable"}
_PROTECTION = {0: "Off", 1: "On", 2: "Unknown"}
_VOLUME_STATUS = {
    0: "FullyDecrypted",
    1: "FullyEncrypted",
    2: "EncryptionInProgress",
    3: "DecryptionInProgress",
    4: "EncryptionPaused",
    5: "DecryptionPaused",
}


def _enum(value: Any, names: dict[int, str]) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return names.get(value, str(value))
    text = str(value or "").strip()
    if text.isdigit():
        return names.get(int(text), text)
    return text


def parse_bitlocker(raw: Any) -> CheckData:
    volumes = []
    for entry in as_list(raw):
        volume_type = _enum(entry.get("VolumeType"), _VOLUME_TYPES)
        protection = _enum(entry.get("ProtectionStatus"), _PROTECTION)
        status = _enum(entry.get("VolumeStatus"), _VOLUME_STATUS)
        if volume_type == "Removable":
            continue
        volumes.append(
            {
                "mount": entry.get("MountPoint"),
                "is_system": volume_type == "OperatingSystem",
                # "Suspended" protection (common after BIOS updates) leaves the key in
                # the clear on disk, so only protection "On" counts as encrypted.
                "encrypted": protection == "On" and status == "FullyEncrypted",
                "protection": protection,
                "status": status,
                "percent": entry.get("EncryptionPercentage"),
                "method": entry.get("EncryptionMethod") or None,
            }
        )
    if not volumes:
        raise CollectorError("Get-BitLockerVolume returned no fixed volumes")
    return _summarise_volumes(volumes, backend="bitlocker")


def _summarise_volumes(volumes: list[CheckData], backend: str) -> CheckData:
    system = [v for v in volumes if v["is_system"]]
    return {
        "backend": backend,
        "system_volume_encrypted": system[0]["encrypted"] if system else None,
        "all_encrypted": all(v["encrypted"] for v in volumes),
        "volumes": volumes,
    }


def collect_encryption(ctx: CollectContext) -> CheckData:
    # Needs an elevated session; the scheduled task runs as SYSTEM.
    return parse_bitlocker(run_powershell_json(ctx.runner, BITLOCKER_SCRIPT, timeout=30))


# ---------------------------------------------------------------- local admins

# S-1-5-32-544 is BUILTIN\Administrators on every language edition of Windows.
LOCAL_ADMINS_SCRIPT = r"""
@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name,
  @{ n = 'ObjectClass'; e = { "$($_.ObjectClass)" } },
  @{ n = 'PrincipalSource'; e = { "$($_.PrincipalSource)" } }
) | ConvertTo-Json -Compress
"""

# Get-LocalGroupMember throws "Failed to compare two elements in the array" when
# the group contains an orphaned SID (a deleted domain account). ADSI still works.
LOCAL_ADMINS_ADSI_SCRIPT = r"""
$name = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate(
  [System.Security.Principal.NTAccount]).Value.Split('\')[1]
$group = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
@($group.Invoke('Members') | ForEach-Object {
  $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null)
}) | ConvertTo-Json -Compress
"""


def parse_local_admins(raw: Any) -> CheckData:
    members = []
    for entry in as_list(raw):
        members.append(
            {
                "name": str(entry.get("Name")),
                "kind": str(entry.get("ObjectClass") or "unknown").lower(),
                "source": str(entry.get("PrincipalSource") or "unknown"),
            }
        )
    return {"members": members, "source": "Get-LocalGroupMember"}


def parse_adsi_members(raw: Any, computer_name: str | None = None) -> CheckData:
    members = []
    for path in as_list(raw):
        text = str(path)
        if text.lower().startswith("winnt://"):
            text = text[len("WinNT://") :]
        parts = [p for p in text.split("/") if p]
        if len(parts) == 1:  # orphaned SID: "WinNT://S-1-5-21-..."
            members.append({"name": parts[0], "kind": "orphaned-sid", "source": "unknown"})
            continue
        # "WORKGROUP/PC01/Administrator" for local accounts, "CONTOSO/jdoe" for domain ones.
        name = "\\".join(parts[-2:])
        local = computer_name is not None and parts[-2].lower() == computer_name.lower()
        members.append({"name": name, "kind": "unknown", "source": "Local" if local else "unknown"})
    return {"members": members, "source": "adsi"}


def collect_local_admins(ctx: CollectContext) -> CheckData:
    try:
        return parse_local_admins(run_powershell_json(ctx.runner, LOCAL_ADMINS_SCRIPT))
    except CollectorError as first:
        try:
            return parse_adsi_members(run_powershell_json(ctx.runner, LOCAL_ADMINS_ADSI_SCRIPT))
        except CollectorError as second:
            raise CollectorError(f"{first}; ADSI fallback: {second}") from second


CHECKS: dict[str, Collector] = {
    "os": collect_os,
    "pending_reboot": collect_pending_reboot,
    "patches": collect_patches,
    "firewall": collect_firewall,
    "antivirus": collect_antivirus,
    "encryption": collect_encryption,
    "local_admins": collect_local_admins,
}
