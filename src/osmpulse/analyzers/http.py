import http.client
import ssl
from time import monotonic
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import dns.exception

from osmpulse import __version__
from osmpulse.analyzers.scope import ScopeError, connect_public
from osmpulse.core.validation import normalize_domain

SECURITY_HEADERS = {
    "strict-transport-security": "Review HSTS where HTTPS deployment is ready.",
    "content-security-policy": "Review a suitable Content Security Policy.",
    "x-content-type-options": "Review X-Content-Type-Options: nosniff.",
    "referrer-policy": "Review an explicit Referrer-Policy.",
    "permissions-policy": "Review whether browser features should be restricted.",
}
REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 3


def scoped_url(base: str, location: str, allowed_hosts: set[str]) -> str:
    if (
        not location
        or len(location) > 8192
        or not location.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 for char in location)
        or "\\" in location
        or location.startswith("///")
    ):
        raise ScopeError("invalid_location")
    try:
        raw = urlsplit(location)
        if raw.scheme and not raw.netloc:
            raise ValueError("absolute URL missing authority")
        parts = urlsplit(urljoin(base, location))
        if parts.scheme != "https" or parts.port not in {None, 443}:
            raise ScopeError("https_port_443_only")
        if parts.username is not None or parts.password is not None:
            raise ScopeError("userinfo_not_allowed")
        host = normalize_domain(parts.hostname or "")
    except ScopeError:
        raise
    except ValueError as exc:
        raise ScopeError("invalid_location") from exc
    if host not in allowed_hosts:
        raise ScopeError("host_outside_allowed_scope")
    if host != urlsplit(base).hostname and parts.query:
        raise ScopeError("cross_host_query_not_allowed")
    # A fresh origin-form request is built; never pass server-supplied headers onward.
    path = quote(parts.path or "/", safe="/%!$&'()*+,;=:@-._~")
    if path.startswith("//"):
        raise ScopeError("invalid_location")
    query = quote(parts.query, safe="/%!$&'()*+,;=:@?-._~")
    return urlunsplit(("https", host, path, query, ""))


def _safe_location(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > 8192 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return "[invalid location omitted]"
    base, query_marker, _ = value.partition("#")[0].partition("?")
    try:
        if urlsplit(base).username is not None:
            return "[location with userinfo omitted]"
    except ValueError:
        return "[invalid location omitted]"
    return base + ("?[redacted]" if query_marker else "")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, timeout: float):
        self.tls_context = ssl.create_default_context()
        super().__init__(host, 443, timeout=timeout, context=self.tls_context)

    def connect(self) -> None:
        deadline = monotonic() + self.timeout
        raw, self.peer_ip = connect_public(self.host, self.timeout)
        try:
            raw.settimeout(max(0.001, deadline - monotonic()))
            self.sock = self.tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _request(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    parts = urlsplit(url)
    conn = _PinnedHTTPSConnection(parts.hostname or "", timeout)
    try:
        target = urlunsplit(("", "", parts.path, parts.query, ""))
        conn.request("GET", target, headers={"User-Agent": f"OsmPulse/{__version__}"})
        with conn.getresponse() as response:
            headers = {name.lower(): value for name, value in response.getheaders()}
            locations = response.headers.get_all("Location", [])
            if len(locations) > 1:
                headers.pop("location", None)
            return response.status, headers, conn.peer_ip
    finally:
        conn.close()


def analyze_http(
    domain: str,
    timeout: float = 5.0,
    *,
    follow_redirects: bool = False,
    allowed_hosts: tuple[str, ...] = (),
) -> dict[str, Any]:
    domain = normalize_domain(domain)
    scope = {domain, *(normalize_domain(host) for host in allowed_hosts)}
    url = f"https://{domain}/"
    deadline = monotonic() + timeout
    chain: list[dict[str, Any]] = []
    result: dict[str, Any] = {"status": "unknown", "redirect_chain": chain, "url": url}
    seen = set()
    for hop in range(MAX_REDIRECTS + 1):
        seen.add(url)
        try:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP chain deadline reached")
            code, headers, peer_ip = _request(url, remaining)
        except ScopeError as exc:
            result["stop_reason"] = str(exc)
            break
        except (OSError, http.client.HTTPException, dns.exception.DNSException) as exc:
            if isinstance(exc, (TimeoutError, dns.exception.Timeout)):
                result["stop_reason"] = "timeout"
            else:
                result["stop_reason"] = type(exc).__name__
            break
        location = headers.get("location")
        safe_location = _safe_location(location)
        chain.append(
            {
                "url": _safe_location(url),
                "status_code": code,
                "location": safe_location,
                "peer_ip": peer_ip,
            }
        )
        result.update(status="observed", status_code=code, redirect_location=safe_location)
        if not 300 <= code < 400:
            result.update(
                final_url=_safe_location(url),
                content_type=headers.get("content-type"),
                security_headers={
                    name: {"present": name in headers, "value": headers.get(name)}
                    for name in SECURITY_HEADERS
                },
            )
            break
        if code not in REDIRECT_CODES or not location:
            result["stop_reason"] = "no_usable_location"
            break
        if not follow_redirects:
            result["stop_reason"] = "redirects_disabled"
            break
        if hop == MAX_REDIRECTS:
            result["stop_reason"] = "redirect_limit"
            break
        try:
            url = scoped_url(url, location, scope)
        except ScopeError as exc:
            result["stop_reason"] = str(exc)
            break
        if url in seen:
            result["stop_reason"] = "redirect_loop"
            break
    return result
