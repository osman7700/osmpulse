"""Fail-closed public-address policy for explicit direct checks."""

import ipaddress
import socket
from time import monotonic

import dns.resolver

from osmpulse.core.validation import normalize_domain


class ScopeError(ValueError):
    pass


def _usable(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return (
            address in ipaddress.ip_network("2000::/3")
            and not address.sixtofour
            and not address.teredo
            and address not in ipaddress.ip_network("2001::/23")
            and address not in ipaddress.ip_network("3fff::/20")
        )
    return not any(
        address in ipaddress.ip_network(net) for net in ("192.0.0.0/24", "192.88.99.0/24")
    )


def resolve_public(host: str, timeout: float) -> list[str]:
    host = normalize_domain(host)
    if host.rsplit(".", 1)[-1] in {"localhost", "local", "internal", "onion", "invalid", "test"}:
        raise ScopeError("local_or_special_use_name")
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    deadline = monotonic() + timeout
    ip_values = []
    for kind in ("A", "AAAA"):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("address lookup deadline reached")
        try:
            answer = resolver.resolve(host + ".", kind, lifetime=remaining, search=False)
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN as exc:
            raise ScopeError("name_not_found") from exc
        ip_values.extend(ipaddress.ip_address(item.address) for item in answer)
    if not ip_values or not all(_usable(address) for address in ip_values):
        raise ScopeError("non_public_or_missing_address")
    return list(dict.fromkeys(map(str, ip_values)))


def connect_public(host: str, timeout: float) -> tuple[socket.socket, str]:
    """Connect to a checked numeric address without resolving the name again."""
    deadline = monotonic() + timeout
    addresses = resolve_public(host, timeout)
    last_error: OSError | None = None
    for address in addresses:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("connection deadline reached")
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(remaining)
            sock.connect((address, 443))
        except OSError as exc:
            sock.close()
            last_error = exc
        else:
            return sock, address
    raise OSError("no public address was reachable") from last_error
