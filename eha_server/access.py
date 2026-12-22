"""Optional named HTTP Basic accounts and bounded per-source failure throttling."""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from collections import OrderedDict
from pathlib import Path
from threading import Lock

from .security import credentials_match
from .settings import Settings


def _derive(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000).hex()


def account_record(user: str, password: str) -> str:
    if (
        not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,80}", user)
        or not password.isascii()
        or not password.isprintable()
        or len(password.strip()) < 16
    ):
        raise ValueError("use a simple account name and at least 16 ASCII password characters")
    salt = secrets.token_bytes(16)
    return f"{user}:pbkdf2-sha256-600000:{salt.hex()}:{_derive(password, salt)}"


def read_accounts(path: Path | None) -> dict[str, tuple[bytes, str]]:
    users = {}
    if path:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            match = re.fullmatch(r"([a-zA-Z0-9_.@-]{1,80}):pbkdf2-sha256-600000:([0-9a-f]{32}):([0-9a-f]{64})", line)
            if not match or match[1] in users:
                raise ValueError("invalid or duplicate administrator record")
            users[match[1]] = (bytes.fromhex(match[2]), match[3])
        if not users:
            raise ValueError("empty administrator file")
    return users


class Access:
    def __init__(self, settings: Settings) -> None:
        self.users = read_accounts(settings.admin_users_file)
        self.settings = settings
        self.lock = Lock()
        self.attempts: OrderedDict[tuple[str, str], tuple[float, int]] = OrderedDict()

    def matches(self, user: str, password: str) -> bool:
        if not self.users:
            return credentials_match(user, password, self.settings.admin_username, self.settings.admin_password)
        salt, expected = self.users.get(user, (bytes(16), "0" * 64))
        return secrets.compare_digest(_derive(password, salt), expected) and user in self.users

    def reserve(self, key: tuple[str, str]) -> bool:
        # Charge in-flight attempts as well. A successful request refunds its slot.
        with self.lock:
            now = time.monotonic()
            start, used = self.attempts.get(key, (now, 0))
            if now - start >= 60:
                start, used = now, 0
            if used >= 12:
                return False
            self.attempts[key] = (start, used + 1)
            self.attempts.move_to_end(key)
            if len(self.attempts) > 4096:
                self.attempts.popitem(last=False)
            return True

    def refund(self, key: tuple[str, str]) -> None:
        with self.lock:
            if key in self.attempts:
                start, used = self.attempts[key]
                self.attempts[key] = (start, max(0, used - 1))
