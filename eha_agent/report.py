"""Builds the JSON report the agent sends to the server."""

from __future__ import annotations

import platform
import socket
import uuid
from datetime import datetime
from typing import Any

from . import REPORT_SCHEMA_VERSION, __version__
from .collectors import CollectContext, checks_for, run_checks
from .commands import Runner, SubprocessRunner
from .timeutil import isoformat, utcnow


def build_report(
    ctx: CollectContext,
    system: str,
    hostname: str,
    report_id: str | None = None,
) -> dict[str, Any]:
    checks = run_checks(checks_for(system), ctx)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "report_id": report_id or str(uuid.uuid4()),
        "agent_version": __version__,
        "collected_at": isoformat(ctx.now),
        "hostname": hostname,
        "os_family": system.lower(),
        "checks": checks,
    }


def collect_local_report(runner: Runner | None = None, now: datetime | None = None) -> dict[str, Any]:
    """Collect a report from the machine this process runs on."""
    import psutil  # imported here so parsers and tests do not need it

    ctx = CollectContext(
        runner=runner or SubprocessRunner(),
        now=now or utcnow(),
        psutil=psutil,
        kernel_release=platform.release(),
    )
    return build_report(ctx, platform.system(), socket.gethostname())
