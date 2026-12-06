"""Collector registry: which checks run on which platform."""

from __future__ import annotations

from . import common, linux, windows
from .base import CollectContext, Collector, run_checks

__all__ = ["CollectContext", "checks_for", "run_checks"]


def checks_for(system: str) -> dict[str, Collector]:
    """Ordered collectors for ``platform.system()`` ("Windows", "Linux")."""
    platform_checks = {"windows": windows.CHECKS, "linux": linux.CHECKS}.get(system.lower())
    if platform_checks is None:
        raise ValueError(f"unsupported platform: {system}")
    return {
        "os": platform_checks["os"],
        "uptime": common.collect_uptime,
        "cpu_memory": common.collect_cpu_memory,
        "disks": common.collect_disks,
        **{name: fn for name, fn in platform_checks.items() if name != "os"},
        "logged_in_users": common.collect_logged_in_users,
    }
