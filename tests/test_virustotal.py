import http.client
import json
from unittest.mock import MagicMock, Mock

import pytest

from osmpulse.intelligence.virustotal import HOST, MAX_RESPONSE_BYTES, lookup_domain


@pytest.fixture
def provider(monkeypatch):
    conn = MagicMock()
    response = conn.getresponse.return_value.__enter__.return_value
    constructor = Mock(return_value=conn)
    monkeypatch.setattr(http.client, "HTTPSConnection", constructor)
    return constructor, conn, response


@pytest.mark.parametrize(
    ("code", "status"),
    [
        (401, "authentication_error"),
        (403, "authentication_error"),
        (429, "rate_limited"),
        (404, "not_found"),
        (307, "unexpected_redirect"),
        (503, "http_error"),
    ],
)
def test_provider_http_failures_do_not_follow_or_read(provider, code, status):
    constructor, conn, response = provider
    response.status = code
    assert lookup_domain("example.com", "fake-test-key")["status"] == status
    assert constructor.call_args.args == (HOST,)
    conn.request.assert_called_once()
    response.read.assert_not_called()
    conn.close.assert_called_once()


def test_provider_returns_normalized_stats_and_hides_key(provider):
    _, conn, response = provider
    response.status = 200
    response.read.return_value = json.dumps(
        {
            "data": {
                "attributes": {
                    "reputation": 2,
                    "last_analysis_stats": {"malicious": 1, "suspicious": 2, "harmless": 50},
                }
            }
        }
    ).encode()
    result = lookup_domain("example.com", "fake-test-key", timeout=3)
    assert result["last_analysis_stats"] == {"malicious": 1, "suspicious": 2, "harmless": 50}
    assert "fake-test-key" not in repr(result)
    assert conn.request.call_args.args == ("GET", "/api/v3/domains/example.com")
    response.read.assert_called_once_with(MAX_RESPONSE_BYTES + 1)


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"not JSON", "invalid_response"),
        (b'{"data": []}', "invalid_response"),
        (
            b'{"data": {"attributes": {"last_analysis_stats": {"malicious": true, "suspicious": 0}}}}',
            "invalid_response",
        ),
        (b"a" * (MAX_RESPONSE_BYTES + 1), "response_too_large"),
    ],
)
def test_oversize_and_malformed_response(provider, body, status):
    _, _, response = provider
    response.status = 200
    response.read.return_value = body
    assert lookup_domain("example.com", "fake-test-key")["status"] == status


def test_key_not_configured_or_malformed_does_not_contact_provider(provider):
    constructor, _, _ = provider
    assert lookup_domain("example.com", "")["status"] == "not_configured"
    assert lookup_domain("example.com", "invalid key")["status"] == "invalid_key_format"
    constructor.assert_not_called()


def test_provider_timeout_is_unknown_result(provider):
    _, conn, _ = provider
    conn.getresponse.side_effect = TimeoutError
    assert lookup_domain("example.com", "fake-test-key")["status"] == "timeout"
    conn.close.assert_called_once()
