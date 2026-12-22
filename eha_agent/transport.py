"""HTTPS client for the server API (standard library only, so the agent stays small)."""

from __future__ import annotations

import http.client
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
        raise ValueError("invalid server URL")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("server URL cannot contain credentials, query or fragment")
    if parts.port == 0 or any(ch.isspace() for ch in url):
        raise ValueError("invalid server URL")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise ValueError("server URL must use https:// (plain http is allowed only for localhost)")
    return url.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl) -> None:  # noqa: ANN001
        return None


def _response(status: int, stream: Any) -> Response:
    limit = 64 * 1024
    body = stream.read(limit + 1)
    if len(body) > limit:
        raise TransportError("oversized response")
    return Response(status, _json_body(body))


class HttpTransport:
    def __init__(self, server_url: str, timeout: float = 15.0, ca_bundle: str | None = None) -> None:
        self.base_url = validate_server_url(server_url)
        self.timeout = timeout
        tls = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_bundle))
        proxy = (
            urllib.request.ProxyHandler({})
            if urlsplit(self.base_url).hostname in LOCAL_HOSTS
            else urllib.request.ProxyHandler()
        )
        self.opener = urllib.request.build_opener(proxy, tls, _NoRedirect())

    def post(self, path: str, payload: dict[str, Any], token: str | None = None) -> Response:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": f"endpoint-health-agent/{__version__}"}
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers, method="POST")  # noqa: S310
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            try:
                response = self.opener.open(request, timeout=self.timeout)
            except urllib.error.HTTPError as exc:
                with exc:
                    return _response(exc.code, exc)
            with response:
                return _response(response.status, response)
        except (OSError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            raise TransportError(str(reason)) from exc


def _json_body(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw or b"{}")
    except (ValueError, RecursionError):
        return {"raw": raw[:200].decode("utf-8", errors="replace")}
    return value if isinstance(value, dict) else {"value": value}
