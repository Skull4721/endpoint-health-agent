"""Date parsing helpers that cope with the formats PowerShell and Linux tools emit."""

from __future__ import annotations

import re
from datetime import UTC, datetime

# Windows PowerShell 5.1 serialises DateTime values as "/Date(1700000000000)/",
# sometimes with a timezone offset suffix such as "/Date(1700000000000+0100)/".
_MS_DATE = re.compile(r"^\\?/Date\((-?\d+)([+-]\d{4})?\)\\?/$")


def utcnow() -> datetime:
    return datetime.now(UTC)


def parse_datetime(value: object) -> datetime | None:
    """Parse a timestamp from PowerShell/ISO/epoch input into an aware UTC datetime.

    Returns None for empty values. Raises ValueError for values that look like a
    timestamp but cannot be parsed, so collectors report the problem instead of
    silently guessing.
    """
    if value is None or value == "":
        return None
    if isinstance(value, dict):
        # PowerShell 5.1 sometimes wraps dates: {"value": "/Date(..)/", "DateTime": "..."}
        inner = value.get("value", value.get("DateTime"))
        return parse_datetime(inner)
    if isinstance(value, bool):
        raise ValueError(f"not a timestamp: {value!r}")
    if isinstance(value, int | float):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if not isinstance(value, str):
        raise ValueError(f"not a timestamp: {value!r}")

    text = value.strip()
    match = _MS_DATE.match(text)
    if match:
        # The epoch milliseconds are always UTC; the offset is display information only.
        return datetime.fromtimestamp(int(match.group(1)) / 1000, tz=UTC)

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # .NET round-trip format ("o") has 7 fractional digits; Python accepts up to 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def isoformat(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def age_days(then: datetime | None, now: datetime) -> float | None:
    if then is None:
        return None
    return round((now - then).total_seconds() / 86400, 2)
