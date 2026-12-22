"""Linux collectors.

Parsers are pure functions over command output or file text; ``collect_*``
functions only decide which command or file to read.
"""

from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, tzinfo
from typing import Any

from ..commands import CollectorError
from ..timeutil import age_days, isoformat
from .base import CheckData, CollectContext, Collector

# --------------------------------------------------------------------------- OS


def parse_os_release(text: str, kernel: str) -> CheckData:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        try:
            parsed = shlex.split(value)
        except ValueError:
            parsed = [value.strip("\"'")]
        fields[key] = parsed[0] if parsed else ""
    name = fields.get("PRETTY_NAME") or fields.get("NAME")
    if not name:
        raise CollectorError("os-release has no NAME")
    return {
        "family": "linux",
        "name": name,
        "version": fields.get("VERSION_ID"),
        "build": None,
        "kernel": kernel or None,
        "distro_id": fields.get("ID"),
    }


def collect_os(ctx: CollectContext) -> CheckData:
    for candidate in ("/etc/os-release", "/usr/lib/os-release"):
        if ctx.exists(candidate):
            return parse_os_release(ctx.read_text(candidate), ctx.kernel_release)
    raise CollectorError("os-release not found")


# --------------------------------------------------------------- pending reboot


def collect_pending_reboot(ctx: CollectContext) -> CheckData:
    # Debian/Ubuntu: update-notifier and unattended-upgrades drop this file.
    if ctx.exists("/var/run/reboot-required"):
        packages: list[str] = []
        if ctx.exists("/var/run/reboot-required.pkgs"):
            listed = ctx.read_text("/var/run/reboot-required.pkgs").splitlines()
            packages = sorted({p.strip() for p in listed if p.strip()})
        return {"pending": True, "reasons": ["reboot-required"], "packages": packages}
    if ctx.exists("/var/lib/dpkg/status"):
        return {"pending": False, "reasons": [], "packages": []}
    # RHEL family: dnf-utils' needs-restarting exits 1 when a reboot is needed.
    result = ctx.runner.run(["needs-restarting", "-r"], timeout=60)
    return parse_needs_restarting(result.returncode, result.stdout)


def parse_needs_restarting(returncode: int, stdout: str) -> CheckData:
    if returncode == 1:
        return {"pending": True, "reasons": ["needs-restarting"], "packages": _core_packages(stdout)}
    if returncode == 0:
        return {"pending": False, "reasons": [], "packages": []}
    raise CollectorError(f"needs-restarting exited {returncode}")


def _core_packages(stdout: str) -> list[str]:
    # Output lists "  * kernel" style lines for packages that need a reboot.
    return sorted({m.group(1) for m in re.finditer(r"^\s*\*\s*(\S+)", stdout, re.MULTILINE)})


# ---------------------------------------------------------------------- patches

_APT_DATE = re.compile(r"^(Start|End)-Date:\s*(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})")


def parse_apt_history(text: str, local_tz: tzinfo) -> datetime | None:
    """Return when the newest apt transaction that upgraded packages finished.

    Only "Upgrade:" transactions count: installing a new tool is not patching.
    apt logs local time, so the caller passes the machine's timezone.
    """
    latest: datetime | None = None
    start: datetime | None = None
    end: datetime | None = None
    upgraded = False
    failed = False
    for line in [*text.splitlines(), ""]:
        match = _APT_DATE.match(line)
        if match:
            stamp = datetime.fromisoformat(f"{match.group(2)} {match.group(3)}").replace(tzinfo=local_tz)
            if match.group(1) == "Start":
                start, end, upgraded, failed = stamp, None, False, False
            else:
                end = stamp
            continue
        if line.startswith("Error:"):
            failed = True
        if line.startswith("Upgrade:"):
            upgraded = True
        if line.strip() == "" and start is not None:
            if upgraded and not failed and end is not None and end >= start:
                finished = end
                if latest is None or finished > latest:
                    latest = finished
            start, end, upgraded = None, None, False
    return latest


_DNF_DATE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?)")
_DNF_UPGRADE_ACTIONS = {"u", "upgrade", "update", "upgraded"}


def parse_dnf_history(text: str, local_tz: tzinfo) -> datetime | None:
    """Parse ``dnf history list`` (dnf4 pipe table, or dnf5 space-separated)."""
    latest: datetime | None = None
    for line in text.splitlines():
        match = _DNF_DATE.search(line)
        if not match:
            continue
        if "|" in line:
            columns = [c.strip() for c in line.split("|")]
            if len(columns) != 5 or not columns[0].isdigit() or not _DNF_DATE.fullmatch(columns[2]):
                continue
            # Skip aborted, failed, empty and ambiguous transactions.
            if not re.fullmatch(r"[1-9]\d*(?:\s+EE)?", columns[4]):
                continue
            if not {a.strip().lower() for a in columns[3].split(",")} & _DNF_UPGRADE_ACTIONS:
                continue
            match = _DNF_DATE.fullmatch(columns[2])
        else:
            if not re.match(r"^\s*\d+\s+(?:dnf5?\s+)?(?:upgrade|update)\b", line, re.I):
                continue
            if not re.fullmatch(r"\s+[1-9]\d*\s*", line[match.end() :]):
                continue
        stamp = datetime.fromisoformat(match.group(1)).replace(tzinfo=local_tz)
        if latest is None or stamp > latest:
            latest = stamp
    return latest


def collect_patches(ctx: CollectContext) -> CheckData:
    # apt and dnf log local wall-clock time.
    local_tz = ctx.local_tz or ctx.now.astimezone().tzinfo
    if ctx.exists("/var/lib/dpkg/status"):
        latest: datetime | None = None
        for log in ("/var/log/apt/history.log", "/var/log/apt/history.log.1.gz", "/var/log/apt/history.log.1"):
            if ctx.exists(log):
                found = parse_apt_history(ctx.read_text(log), local_tz)
                if found and (latest is None or found > latest):
                    latest = found
        if latest is None:
            raise CollectorError("no package upgrades recorded in apt history")
        return _patch_data(latest, ctx.now, "apt-history")
    result = ctx.runner.run(["dnf", "history", "list"], timeout=60)
    if result.returncode != 0:
        raise CollectorError(f"dnf history failed: {result.stderr.strip()[:200]}")
    latest = parse_dnf_history(result.stdout, local_tz)
    if latest is None:
        raise CollectorError("no upgrades recorded in dnf history")
    return _patch_data(latest, ctx.now, "dnf-history")


def _patch_data(latest: datetime, now: datetime, source: str) -> CheckData:
    return {
        "last_installed_at": isoformat(latest),
        "last_update_id": None,
        "update_count": None,
        "source": source,
        "age_days": age_days(latest, now),
    }


# --------------------------------------------------------------------- firewall


def parse_ufw_status(returncode: int, stdout: str, stderr: str) -> bool | None:
    text = stdout.strip().lower()
    if "status: active" in text:
        return True
    if "status: inactive" in text:
        return False
    if "root" in stderr.lower():
        raise CollectorError("ufw status needs root")
    return None


def parse_firewalld_state(returncode: int, stdout: str) -> bool | None:
    text = stdout.strip().lower()
    if text == "running":
        return True
    if text == "not running":
        return False
    return None


def parse_nft_ruleset(text: str) -> bool:
    """Look for input-hook filtering in nft JSON, ignoring comments and other chains."""
    if not text.strip():
        return False
    try:
        items = json.loads(text)["nftables"]
        if not isinstance(items, list):
            raise ValueError
        hooks = set()
        for item in items:
            chain = item.get("chain", {})
            if chain.get("hook") == "input" and chain.get("family") in {"ip", "ip6", "inet"}:
                if chain.get("policy") == "drop":
                    return True
                hooks.add((chain["family"], chain["table"], chain["name"]))
        for item in items:
            rule = item.get("rule")
            if (
                rule
                and (rule["family"], rule["table"], rule["chain"]) in hooks
                and any(isinstance(expr, dict) and ("drop" in expr or "reject" in expr) for expr in rule["expr"])
            ):
                return True
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise CollectorError("invalid nftables JSON") from exc
    return False


def collect_firewall(ctx: CollectContext) -> CheckData:
    findings: dict[str, bool] = {}
    errors: list[str] = []

    def probe(name: str, args: list[str], parse) -> None:  # noqa: ANN001 - small local callable
        try:
            result = ctx.runner.run(args, timeout=15)
        except CollectorError as exc:
            errors.append(str(exc))
            return
        try:
            value = parse(result)
        except CollectorError as exc:
            errors.append(f"{name}: {exc}")
            return
        if value is not None:
            findings[name] = value

    probe("ufw", ["ufw", "status"], lambda r: parse_ufw_status(r.returncode, r.stdout, r.stderr))
    probe("firewalld", ["firewall-cmd", "--state"], lambda r: parse_firewalld_state(r.returncode, r.stdout))

    def nft(result) -> bool | None:  # noqa: ANN001
        if result.returncode != 0:
            raise CollectorError(result.stderr.strip()[:200] or f"exit {result.returncode}")
        return parse_nft_ruleset(result.stdout)

    probe("nftables", ["nft", "-j", "list", "ruleset"], nft)

    if not findings:
        raise CollectorError("could not determine firewall state: " + "; ".join(errors))
    active = [name for name, on in findings.items() if on]
    return {
        "enabled": bool(active),
        "backend": active[0] if active else ",".join(findings),
        "profiles": findings,
    }


# -------------------------------------------------------------------- antivirus

CLAMAV_DB_FILES = ("daily.cld", "daily.cvd", "main.cld", "main.cvd")


def collect_antivirus(ctx: CollectContext) -> CheckData:
    updated: datetime | None = None
    for name in CLAMAV_DB_FILES:
        path = ctx.path(f"/var/lib/clamav/{name}")
        if path.exists():
            stamp = datetime.fromtimestamp(path.stat().st_mtime).astimezone()
            if updated is None or stamp > updated:
                updated = stamp
    if updated is None:
        return {
            "product": None,
            "enabled": False,
            "realtime_enabled": None,
            "signature_updated_at": None,
            "signature_age_days": None,
            "signature_up_to_date": None,
            "source": "none-found",
        }
    result = ctx.runner.run(["systemctl", "is-active", "clamav-daemon", "clamd@scan"], timeout=10)
    active = "active" in {line.strip() for line in result.stdout.splitlines()}
    return {
        "product": "ClamAV",
        "enabled": active,
        "realtime_enabled": None,
        "signature_updated_at": isoformat(updated),
        "signature_age_days": age_days(updated, ctx.now),
        "signature_up_to_date": None,
        "source": "clamav",
    }


# ------------------------------------------------------------------- encryption

LSBLK_ARGS = ["lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINT"]
_IGNORED_MOUNTS = ("[SWAP]",)
_IGNORED_PREFIXES = ("/boot", "/snap/")


def parse_lsblk(text: str) -> CheckData:
    try:
        tree = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"lsblk returned invalid JSON: {exc.msg}") from exc
    volumes: list[CheckData] = []

    def walk(node: dict[str, Any], encrypted_above: bool) -> None:
        encrypted = encrypted_above or node.get("type") == "crypt" or node.get("fstype") == "crypto_LUKS"
        mounts = node.get("mountpoints") or [node.get("mountpoint")]
        for mount in mounts:
            if not mount or mount in _IGNORED_MOUNTS or mount.startswith(_IGNORED_PREFIXES):
                continue
            if node.get("type") == "loop":
                continue
            volumes.append(
                {
                    "mount": mount,
                    "is_system": mount == "/",
                    # Only the device-mapper crypt layer means data is actually encrypted;
                    # a crypto_LUKS partition with nothing unlocked has no mountpoint at all.
                    "encrypted": encrypted_above or node.get("type") == "crypt",
                    "device": node.get("name"),
                }
            )
        for child in node.get("children") or []:
            walk(child, encrypted)

    for device in tree.get("blockdevices") or []:
        walk(device, False)
    if not any(v["is_system"] for v in volumes):
        raise CollectorError("root filesystem is not a block device (container or network root)")
    system = next(v for v in volumes if v["is_system"])
    return {
        "backend": "luks",
        "system_volume_encrypted": system["encrypted"],
        "all_encrypted": all(v["encrypted"] for v in volumes),
        "volumes": volumes,
    }


def collect_encryption(ctx: CollectContext) -> CheckData:
    result = ctx.runner.run(LSBLK_ARGS, timeout=15)
    if result.returncode != 0:
        raise CollectorError(f"lsblk failed: {result.stderr.strip()[:200]}")
    return parse_lsblk(result.stdout)


# ---------------------------------------------------------------- local admins

ADMIN_GROUPS = ("sudo", "wheel", "admin")


def parse_admins(group_text: str, passwd_text: str) -> CheckData:
    members: list[CheckData] = []
    seen: set[str] = set()
    primary_groups: dict[str, list[str]] = {}
    for line in passwd_text.splitlines():
        fields = line.split(":")
        if len(fields) >= 4:
            primary_groups.setdefault(fields[3], []).append(fields[0])
        if len(fields) >= 4 and fields[2] == "0" and fields[0] not in seen:
            seen.add(fields[0])
            members.append({"name": fields[0], "kind": "user", "source": "uid0"})
    for line in group_text.splitlines():
        fields = line.strip().split(":")
        if len(fields) < 4 or fields[0] not in ADMIN_GROUPS:
            continue
        users = [*fields[3].split(","), *primary_groups.get(fields[2], [])]
        for user in filter(None, (u.strip() for u in users)):
            if user not in seen:
                seen.add(user)
                members.append({"name": user, "kind": "user", "source": f"group:{fields[0]}"})
    return {"members": members, "source": "group-file"}


def collect_local_admins(ctx: CollectContext) -> CheckData:
    # getent covers LDAP/SSSD groups as well; exit code 2 just means a group is absent.
    result = ctx.runner.run(["getent", "group", *ADMIN_GROUPS], timeout=15)
    if result.returncode not in (0, 2):
        raise CollectorError(f"getent failed: exit {result.returncode}")
    return parse_admins(result.stdout, ctx.read_text("/etc/passwd"))


CHECKS: dict[str, Collector] = {
    "os": collect_os,
    "pending_reboot": collect_pending_reboot,
    "patches": collect_patches,
    "firewall": collect_firewall,
    "antivirus": collect_antivirus,
    "encryption": collect_encryption,
    "local_admins": collect_local_admins,
}
