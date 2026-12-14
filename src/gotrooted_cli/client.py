"""Small, dependency-free HTTP clients for GotRooted and IPWHOIS."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

from . import __version__

DEFAULT_BASE_URL = "https://gotrooted.org"
USER_AGENT = f"GotRootedCLI/{__version__} (+https://gotrooted.org/developers)"


class GotRootedError(Exception):
    """A user-facing API, network, or input error."""


class APIError(GotRootedError):
    def __init__(self, message: str, status: int | None = None, retry_after: str | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def _decode_json(body: bytes, service: str) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise APIError(f"{service} returned an invalid JSON response") from exc


def _http_get(url: str, *, timeout: float, headers: Mapping[str, str], service: str) -> Any:
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return _decode_json(response.read(), service)
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        detail = ""
        try:
            payload = _decode_json(exc.read(), service)
            if isinstance(payload, dict):
                detail = str(payload.get("error") or payload.get("message") or "")
        except APIError:
            pass
        message = f"{service} returned HTTP {exc.code}"
        if detail:
            message += f": {detail}"
        raise APIError(message, exc.code, retry_after) from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise APIError(f"Could not reach {service}: {reason}") from exc


def _query_url(base_url: str, path: str, params: Mapping[str, Any] | None = None) -> str:
    url = f"{base_url.rstrip('/')}{path}"
    if params:
        encoded = urllib.parse.urlencode({key: value for key, value in params.items() if value is not None})
        if encoded:
            url = f"{url}?{encoded}"
    return url


class GotRootedClient:
    """Calls the documented public GotRooted JSON API without credentials."""

    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 12.0):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise GotRootedError("API base URL must be an absolute HTTP or HTTPS URL")
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise GotRootedError("Use HTTPS for non-local API base URLs")
        if parsed.username is not None or parsed.password is not None:
            raise GotRootedError("API base URL cannot contain embedded credentials")
        if parsed.query or parsed.fragment:
            raise GotRootedError("API base URL cannot include a query string or fragment")
        if not 1 <= timeout <= 120:
            raise GotRootedError("Timeout must be between 1 and 120 seconds")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def get(self, path: str, params: Mapping[str, Any] | None = None) -> Any:
        return _http_get(
            _query_url(self.base_url, path, params),
            timeout=self.timeout,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            service="GotRooted API",
        )

    def cve(self, cve_id: str) -> Any:
        return self.get(f"/api/cve/{urllib.parse.quote(cve_id, safe='')}")

    def cves(self, query: str, *, limit: int = 10, severity: str | None = None,
             kev: bool = False, sort: str | None = None, page: int | None = None) -> Any:
        return self.get("/api/cves", {
            "q": query, "limit": limit, "severity": severity,
            "kev": "true" if kev else None, "sort": sort, "page": page,
        })

    def exploits(self, query: str, *, limit: int = 10, platform: str | None = None,
                 year: int | None = None, month: int | None = None) -> Any:
        return self.get("/api/exploits", {
            "q": query, "limit": limit, "os": platform, "year": year, "month": month,
        })

    def exploit(self, exploit_id: str) -> Any:
        return self.get(f"/api/exploit/{urllib.parse.quote(exploit_id, safe='')}")

    def kev(self, *, limit: int = 10, page: int = 1) -> Any:
        return self.get("/api/kev", {"limit": limit, "page": page})

    def trending(self, *, limit: int = 6) -> Any:
        return self.get("/api/trending.json", {"limit": limit})


def ip_lookup(address: str, *, timeout: float = 12.0) -> dict[str, Any]:
    """Look up one literal IP address using the optional IPWHOIS free endpoint."""
    if not 1 <= timeout <= 120:
        raise GotRootedError("Timeout must be between 1 and 120 seconds")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise GotRootedError("Enter a valid IPv4 or IPv6 address (hostnames are not accepted)") from exc
    if not ip.is_global:
        raise GotRootedError("Only globally routable IPv4 or IPv6 addresses can be looked up")
    canonical_ip = ip.compressed
    url = f"https://ipwho.is/{urllib.parse.quote(canonical_ip, safe=':')}"
    payload = _http_get(
        url,
        timeout=timeout,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        service="IPWHOIS lookup service",
    )
    if not isinstance(payload, dict):
        raise APIError("IPWHOIS returned an unexpected response")
    if not payload.get("success", False):
        raise APIError(f"IP lookup failed: {payload.get('message') or 'provider rejected the address'}")
    return payload
