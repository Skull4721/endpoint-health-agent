"""HTTPS client for the server API (standard library only, so the agent stays small)."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from . import __version__

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class TransportError(Exception):
    """The server could not be reached (DNS, TCP, TLS or timeout)."""


@dataclass(frozen=True)
class Response:
    status: int
    body: dict[str, Any]


def validate_server_url(url: str) -> str:
    """Require HTTPS, except for a server on the same machine (local demo)."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"invalid server URL: {url!r}")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise ValueError("server URL must use https:// (plain http is allowed only for localhost)")
    return url.rstrip("/")


class HttpTransport:
    def __init__(self, server_url: str, timeout: float = 15.0, ca_bundle: str | None = None) -> None:
        self.base_url = validate_server_url(server_url)
        self.timeout = timeout
        self.context = ssl.create_default_context(cafile=ca_bundle)

    def post(self, path: str, payload: dict[str, Any], token: str | None = None) -> Response:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": f"endpoint-health-agent/{__version__}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        # base_url is validated to be http(s) in __init__, so no file:// or custom schemes.
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method="POST")  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as resp:  # noqa: S310
                return Response(resp.status, _json_body(resp.read()))
        except urllib.error.HTTPError as exc:
            return Response(exc.code, _json_body(exc.read()))
        except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError) as exc:
            reason = getattr(exc, "reason", exc)
            raise TransportError(str(reason)) from exc


def _json_body(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return {"raw": raw[:200].decode("utf-8", errors="replace")}
    return value if isinstance(value, dict) else {"value": value}
