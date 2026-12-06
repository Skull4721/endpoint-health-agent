"""Agent configuration: where the server is and the device token it issued."""

from __future__ import annotations

import json
import os
import platform
from dataclasses import asdict, dataclass, field
from pathlib import Path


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
    device_token: str = ""
    ca_bundle: str | None = None
    queue_dir: str = field(default_factory=lambda: str(default_queue_dir()))
    queue_max_items: int = 200
    request_timeout: float = 15.0
    # Persisted backoff between scheduled runs after the server is unreachable.
    backoff_base_seconds: float = 900.0
    backoff_cap_seconds: float = 6 * 3600.0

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
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(asdict(self), handle, indent=2)
        tmp.replace(path)
