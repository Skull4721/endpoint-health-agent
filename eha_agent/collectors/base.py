"""Collector plumbing shared by the Windows and Linux collectors."""

from __future__ import annotations

import gzip
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from pathlib import Path, PurePosixPath
from typing import Any

from ..commands import MAX_OUTPUT, CollectorError, Runner

log = logging.getLogger(__name__)

CheckData = dict[str, Any]
Collector = Callable[["CollectContext"], CheckData]


@dataclass
class CollectContext:
    """Everything a collector may touch, so tests can replace all of it.

    ``root`` lets Linux collectors read files such as /etc/os-release from a
    fixture directory instead of the real filesystem.
    """

    runner: Runner
    now: datetime
    root: Path = field(default_factory=lambda: Path("/"))
    psutil: Any = None
    kernel_release: str = ""
    local_tz: tzinfo | None = None

    def path(self, absolute: str) -> Path:
        relative = PurePosixPath(absolute).relative_to("/")
        return self.root.joinpath(*relative.parts)

    def exists(self, absolute: str) -> bool:
        return self.path(absolute).exists()

    def read_text(self, absolute: str) -> str:
        path = self.path(absolute)
        try:
            with gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb") as handle:
                raw = handle.read(MAX_OUTPUT + 1)
            if len(raw) > MAX_OUTPUT:
                raise CollectorError(f"{absolute} exceeds {MAX_OUTPUT} bytes")
            return raw.decode("utf-8", errors="replace")
        except FileNotFoundError as exc:
            raise CollectorError(f"file not found: {absolute}") from exc
        except PermissionError as exc:
            raise CollectorError(f"permission denied reading {absolute}") from exc
        except OSError as exc:
            raise CollectorError(f"could not read {absolute}: {exc}") from exc


_LIMITS = {"volumes": 64, "members": 500, "users": 200, "packages": 500, "reasons": 20, "profiles": 16, "signals": 16}


def _bounded(value: Any, check: str, field_name: str = "") -> None:
    if isinstance(value, (list, dict)) and len(value) > _LIMITS.get(field_name, 500):
        raise CollectorError(f"{field_name} exceeds inventory limit of {_LIMITS.get(field_name, 500)}")
    if isinstance(value, dict):
        for key, item in value.items():
            _bounded(key, check)
            _bounded(item, check, key)
    elif isinstance(value, list):
        for item in value:
            _bounded(item, check)
    elif isinstance(value, str):
        limit = 256 if (check, field_name) in {("disks", "mount"), ("local_admins", "name")} else 200
        if len(value) > limit or "\x00" in value or (limit == 256 and not value):
            raise CollectorError(f"{field_name or check} exceeds text limits")


def run_checks(checks: Mapping[str, Collector], ctx: CollectContext) -> dict[str, dict[str, Any]]:
    """Run every collector; one failing never stops the others.

    Each entry becomes ``{"status": "ok", "data": {...}, "error": None}`` or
    ``{"status": "unknown", "data": None, "error": "<why>"}``.
    """
    results: dict[str, dict[str, Any]] = {}
    # Reserve space for the envelope and the worst case of escaped error strings.
    remaining = 256 * 1024 - 4096 - 6200 * len(checks)
    for name, collector in checks.items():
        try:
            data = collector(ctx)
            _bounded(data, name)
            size = len(json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")))
            if size > min(remaining, 96 * 1024):
                raise CollectorError(f"{name} exceeds report size budget")
            remaining -= size
            results[name] = {"status": "ok", "data": data, "error": None}
        except CollectorError as exc:
            results[name] = {"status": "unknown", "data": None, "error": str(exc).replace("\x00", "?")[:500]}
        except Exception as exc:
            log.exception("collector %s crashed", name)
            message = f"collector error: {type(exc).__name__}: {exc}"
            results[name] = {"status": "unknown", "data": None, "error": message.replace("\x00", "?")[:500]}
    return results


def to_bool(value: Any) -> bool | None:
    """Interpret the many shapes PowerShell uses for booleans (True, 1, "True", "On")."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "on", "yes", "enabled"}:
            return True
        if lowered in {"false", "0", "off", "no", "disabled"}:
            return False
    raise CollectorError(f"unexpected boolean value: {value!r}")
