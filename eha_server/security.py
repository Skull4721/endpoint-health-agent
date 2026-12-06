"""Token and enrollment-code generation, hashing, and admin authentication."""

from __future__ import annotations

import hashlib
import re
import secrets

# No 0/O/1/I/L so codes can be read over the phone without mistakes.
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
TOKEN_PREFIX = "eha_"  # noqa: S105 - a prefix, not a secret


def hash_secret(secret: str) -> str:
    """SHA-256 of a high-entropy secret.

    Tokens and codes are random (>= 79 bits), so a fast hash is enough: there is
    nothing to brute-force the way there is with a human-chosen password. Hashing
    means a database leak does not hand out working device tokens.
    """
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def new_device_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def new_enrollment_code() -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(16))
    return "-".join(raw[i : i + 4] for i in range(0, 16, 4))


def normalise_code(code: str) -> str:
    """Accept codes typed with spaces, without dashes or in lower case."""
    compact = re.sub(r"[\s\-]", "", code).upper()
    return "-".join(compact[i : i + 4] for i in range(0, len(compact), 4))


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def credentials_match(username: str, password: str, expected_user: str, expected_password: str) -> bool:
    if not expected_password:
        return False  # admin access is disabled until a password is configured
    user_ok = secrets.compare_digest(username.encode(), expected_user.encode())
    password_ok = secrets.compare_digest(password.encode(), expected_password.encode())
    return user_ok and password_ok
