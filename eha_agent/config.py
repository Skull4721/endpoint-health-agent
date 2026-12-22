"""Agent configuration: where the server is and the device token it issued."""

from __future__ import annotations

import json
import math
import os
import platform
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .private_file import write_json


def default_config_path() -> Path:
    if platform.system() == "Windows":
        base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return base / "EndpointHealthAgent" / "agent.json"
    return Path("/etc/endpoint-health-agent/agent.json")


def default_queue_dir() -> Path:
    if platform.system() == "Windows":
        base = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        return base / "EndpointHealthAgent" / "queue"
    return Path("/var/lib/endpoint-health-agent/queue")


@dataclass
class AgentConfig:
    server_url: str
    device_id: str = ""
    device_token: str = field(default="", repr=False)
    ca_bundle: str | None = None
    queue_dir: str = field(default_factory=lambda: str(default_queue_dir()))
    queue_max_items: int = 200
    request_timeout: float = 15.0
    # Persisted backoff between scheduled runs after the server is unreachable.
    backoff_base_seconds: float = 900.0
    backoff_cap_seconds: float = 6 * 3600.0

    def __post_init__(self) -> None:
        if type(self.queue_max_items) is not int or not 1 <= self.queue_max_items <= 10000:
            raise ValueError("queue_max_items must be between 1 and 10000")
        for value in (self.request_timeout, self.backoff_base_seconds, self.backoff_cap_seconds):
            if type(value) not in (int, float) or not 0 < value <= 604800 or not math.isfinite(value):
                raise ValueError("timeouts must be positive finite seconds within one week")
        if self.request_timeout > 120 or self.backoff_base_seconds > self.backoff_cap_seconds:
            raise ValueError("request timeout exceeds 120s or backoff base exceeds cap")

    @classmethod
    def load(cls, path: Path) -> AgentConfig:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise SystemExit(f"config not found: {path} (run 'enroll' first)") from exc
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def save(self, path: Path) -> None:
        """Write the config readable only by the owner: it contains the device token."""
        write_json(path, asdict(self))
