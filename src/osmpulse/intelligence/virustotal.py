import http.client
import json
import ssl
from typing import Any

from osmpulse.core.validation import normalize_domain

HOST = "www.virustotal.com"
MAX_RESPONSE_BYTES = 1024 * 1024
STAT_NAMES = ("malicious", "suspicious", "harmless", "undetected", "timeout")


def lookup_domain(domain: str, api_key: str, timeout: float = 5.0) -> dict[str, Any]:
    if not api_key:
        return {"status": "not_configured"}
    domain = normalize_domain(domain)
    if not api_key.isascii() or not api_key.isprintable() or any(c.isspace() for c in api_key):
        return {"status": "invalid_key_format"}
    conn = http.client.HTTPSConnection(HOST, timeout=timeout, context=ssl.create_default_context())
    try:
        conn.request(
            "GET",
            f"/api/v3/domains/{domain}",
            headers={
                "x-apikey": api_key,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
        with conn.getresponse() as response:
            code = response.status
            if code == 429:
                return {"status": "rate_limited"}
            if code in {401, 403}:
                return {"status": "authentication_error"}
            if code == 404:
                return {"status": "not_found"}
            if 300 <= code < 400:
                return {"status": "unexpected_redirect"}
            if code != 200:
                return {"status": "http_error", "status_code": code}
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except TimeoutError:
        return {"status": "timeout"}
    except (OSError, http.client.HTTPException):
        return {"status": "network_error"}
    finally:
        conn.close()

    if len(body) > MAX_RESPONSE_BYTES:
        return {"status": "response_too_large"}
    try:
        payload = json.loads(body)["data"]["attributes"]
        stats = payload["last_analysis_stats"]
        if not isinstance(stats, dict) or not all(
            type(stats.get(key)) is int and stats[key] >= 0 for key in ("malicious", "suspicious")
        ):
            return {"status": "invalid_response"}
    except (ValueError, KeyError, TypeError, RecursionError):
        return {"status": "invalid_response"}
    return {
        "status": "ok",
        "reputation": payload.get("reputation") if type(payload.get("reputation")) is int else None,
        "last_analysis_date": (
            payload.get("last_analysis_date")
            if type(payload.get("last_analysis_date")) is int
            else None
        ),
        "last_analysis_stats": {
            key: stats[key] for key in STAT_NAMES if type(stats.get(key)) is int and stats[key] >= 0
        },
    }
