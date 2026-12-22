"""Server configuration from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent
DEFAULT_POLICY = _PACKAGE / "defaults" / "policy.yaml"
if not DEFAULT_POLICY.is_file():
    DEFAULT_POLICY = _PACKAGE.parent / "config" / "policy.yaml"


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default="sqlite:///./endpoint_health.db", repr=False)
    policy_path: Path = DEFAULT_POLICY
    admin_username: str = "admin"
    admin_password: str = field(default="", repr=False)
    admin_users_file: Path | None = None
    max_report_bytes: int = 256 * 1024
    max_report_age_hours: int = 7 * 24
    max_clock_skew_minutes: int = 10
    enrollment_code_ttl_hours: int = 72
    history_points: int = 60

    def __post_init__(self) -> None:
        for key, low, high in (
            ("max_report_bytes", 1, 4 * 1024 * 1024),
            ("max_report_age_hours", 1, 87600),
            ("max_clock_skew_minutes", 0, 1440),
            ("enrollment_code_ttl_hours", 1, 720),
            ("history_points", 1, 500),
        ):
            number = getattr(self, key)
            if type(number) is not int or not low <= number <= high:
                raise ValueError(f"{key} must be an integer between {low} and {high}")
        if self.admin_users_file and self.admin_password:
            raise ValueError("choose either ADMIN_USERS_FILE or ADMIN_PASSWORD")

    @classmethod
    def from_env(cls, dotenv: Path | None = Path(".env")) -> Settings:
        env = {**read_dotenv(dotenv), **os.environ} if dotenv else dict(os.environ)
        password = env.get("ADMIN_PASSWORD", "")
        if not password.strip() or password in {"change-me-to-a-long-random-value", "demo-only-password"}:
            password = ""
        return cls(
            database_url=env.get("DATABASE_URL", cls.database_url),
            policy_path=Path(env.get("POLICY_PATH", str(DEFAULT_POLICY))),
            admin_username=env.get("ADMIN_USERNAME", cls.admin_username),
            admin_password=password,
            admin_users_file=Path(env["ADMIN_USERS_FILE"]) if env.get("ADMIN_USERS_FILE") else None,
            history_points=int(env.get("HISTORY_POINTS", cls.history_points)),
            max_report_bytes=int(env.get("MAX_REPORT_BYTES", cls.max_report_bytes)),
            max_report_age_hours=int(env.get("MAX_REPORT_AGE_HOURS", cls.max_report_age_hours)),
            max_clock_skew_minutes=int(env.get("MAX_CLOCK_SKEW_MINUTES", cls.max_clock_skew_minutes)),
            enrollment_code_ttl_hours=int(env.get("ENROLLMENT_CODE_TTL_HOURS", cls.enrollment_code_ttl_hours)),
        )


def read_dotenv(path: Path) -> dict[str, str]:
    """Minimal .env reader: KEY=VALUE lines, # comments, optional quotes. Real env vars win."""
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip("'\"")
    return values
