"""Cross-platform collectors built on psutil."""

from __future__ import annotations

from concurrent.futures import Future, TimeoutError
from datetime import UTC, datetime
from threading import Thread
from typing import Any

from ..commands import CollectorError
from ..timeutil import isoformat
from .base import CheckData, CollectContext

# Filesystems that never hold user data or that are always "full" by design.
PSEUDO_FILESYSTEMS = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fusectl",
        "hugetlbfs",
        "iso9660",
        "mqueue",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "ramfs",
        "securityfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
        "udf",
        "cdfs",
    }
)
SKIPPED_MOUNT_PREFIXES = ("/snap/", "/boot/efi", "/var/lib/docker/", "/run/")


def _gb(value: int) -> float:
    return round(value / 1024**3, 2)


def collect_uptime(ctx: CollectContext) -> CheckData:
    boot = datetime.fromtimestamp(ctx.psutil.boot_time(), tz=UTC)
    return {
        "boot_time": isoformat(boot),
        "uptime_days": round((ctx.now - boot).total_seconds() / 86400, 2),
    }


def collect_cpu_memory(ctx: CollectContext) -> CheckData:
    memory = ctx.psutil.virtual_memory()
    return {
        "cpu_percent": float(ctx.psutil.cpu_percent(interval=1)),
        "cpu_count": ctx.psutil.cpu_count(),
        "memory_total_mb": int(memory.total / 1024**2),
        "memory_percent": float(memory.percent),
    }


def should_report_partition(mountpoint: str, fstype: str, opts: str) -> bool:
    """Decide whether a partition is a real data volume worth checking for free space."""
    if mountpoint == "/":
        # In containers the root filesystem is overlay; it is still the disk that fills up.
        return True
    if fstype.lower() in PSEUDO_FILESYSTEMS:
        return False
    if "cdrom" in opts.lower():  # Windows optical drives report 0 bytes free
        return False
    return not any(mountpoint.startswith(prefix) for prefix in SKIPPED_MOUNT_PREFIXES)


DISK_TIMEOUT = 15.0


def collect_disks(ctx: CollectContext) -> CheckData:
    # OS calls on unresponsive mounts can block indefinitely. A daemon does
    # not hold up the one-shot agent at shutdown.
    result: Future[CheckData] = Future()

    def run() -> None:
        try:
            result.set_result(_disk_inventory(ctx))
        except Exception as exc:  # noqa: BLE001 - forward to the caller for per-check handling
            result.set_exception(exc)

    Thread(target=run, daemon=True).start()
    try:
        return result.result(timeout=DISK_TIMEOUT)
    except TimeoutError as exc:
        raise CollectorError("disk inventory timed out") from exc


def _disk_inventory(ctx: CollectContext) -> CheckData:
    volumes: list[dict[str, Any]] = []
    seen_devices: set[str] = set()
    errors: list[str] = []
    for part in ctx.psutil.disk_partitions(all=False):
        if not should_report_partition(part.mountpoint, part.fstype, part.opts):
            continue
        # Bind mounts show the same device several times; report it once.
        if part.device and part.device in seen_devices and part.mountpoint != "/":
            continue
        try:
            usage = ctx.psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError) as exc:  # e.g. a card reader with no media
            errors.append(f"{part.mountpoint}: {exc}")
            continue
        if usage.total == 0:
            continue
        if len(volumes) >= 64:
            raise CollectorError("disk inventory exceeds 64 volumes")
        seen_devices.add(part.device)
        volumes.append(
            {
                "mount": part.mountpoint,
                "fstype": part.fstype,
                "total_gb": _gb(usage.total),
                "free_gb": _gb(usage.free),
                "free_percent": round(usage.free / usage.total * 100, 1),
            }
        )
    if not volumes:
        raise CollectorError("no disk volumes found" + (f" ({'; '.join(errors)})" if errors else ""))
    return {"volumes": volumes}


def collect_logged_in_users(ctx: CollectContext) -> CheckData:
    names = set()
    for session in ctx.psutil.users():
        if session.name:
            names.add(session.name)
        if len(names) > 200:
            raise CollectorError("user inventory exceeds 200 users")
    return {"users": sorted(names)}
