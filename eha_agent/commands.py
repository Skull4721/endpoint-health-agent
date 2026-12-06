"""Running external commands with timeouts.

Collectors never call subprocess directly; they take a ``Runner`` so tests can
substitute recorded command output.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any, Protocol

DEFAULT_TIMEOUT = 20.0

# Prepended to every PowerShell snippet: fail fast, no progress bars on stdout,
# UTF-8 output so names with non-ASCII characters survive the round trip.
POWERSHELL_PRELUDE = (
    "$ErrorActionPreference = 'Stop'; "
    "$ProgressPreference = 'SilentlyContinue'; "
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
)


class CollectorError(Exception):
    """A collector could not determine its value. The message is reported upstream."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT) -> CommandResult: ...


class SubprocessRunner:
    """Runs real commands. Missing binaries and timeouts become CollectorError."""

    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT) -> CommandResult:
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError as exc:
            raise CollectorError(f"command not found: {args[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise CollectorError(f"command timed out after {timeout:.0f}s: {args[0]}") from exc
        except OSError as exc:
            raise CollectorError(f"could not run {args[0]}: {exc}") from exc
        return CommandResult(
            returncode=completed.returncode,
            stdout=_decode(completed.stdout),
            stderr=_decode(completed.stderr),
        )


def _decode(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return text.lstrip("﻿")


def powershell_args(script: str) -> list[str]:
    return [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        POWERSHELL_PRELUDE + script,
    ]


def run_powershell_json(runner: Runner, script: str, timeout: float = DEFAULT_TIMEOUT) -> Any:
    """Run a PowerShell snippet that ends in ConvertTo-Json and return the parsed value.

    Empty output (a cmdlet that returned nothing) is returned as None.
    """
    result = runner.run(powershell_args(script), timeout=timeout)
    if result.returncode != 0:
        raise CollectorError(_first_line(result.stderr) or f"powershell exited {result.returncode}")
    text = result.stdout.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"powershell returned invalid JSON: {exc.msg}") from exc


def as_list(value: Any) -> list[Any]:
    """ConvertTo-Json emits a bare object for a single result and an array for many."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:300]
    return ""
