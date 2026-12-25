import ssl
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from osmpulse.analyzers.scope import connect_public


def analyze_tls(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    context = ssl.create_default_context()
    deadline = monotonic() + timeout
    raw, address = connect_public(domain, timeout)
    with raw:
        raw.settimeout(max(0.001, deadline - monotonic()))
        with context.wrap_socket(raw, server_hostname=domain) as conn:
            cert = conn.getpeercert()
            expires = cert.get("notAfter")
            expiry = (
                datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), UTC) if expires else None
            )
            cipher = conn.cipher()
            return {
                "status": "observed",
                "peer_ip": address,
                "tls_version": conn.version(),
                "cipher": cipher[0] if cipher else None,
                "issuer": [
                    [key, value] for group in cert.get("issuer", ()) for key, value in group
                ],
                "subject": [
                    [key, value] for group in cert.get("subject", ()) for key, value in group
                ],
                "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
                "expires_at": expiry.isoformat() if expiry else None,
                "days_until_expiry": (expiry - datetime.now(UTC)).days if expiry else None,
            }
