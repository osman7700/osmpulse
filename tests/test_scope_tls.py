import socket
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import dns.resolver
import pytest

from osmpulse.analyzers import scope, tls


@pytest.mark.parametrize(
    "private",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.1.2",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "2002::1",
    ],
)
def test_rejects_mixed_public_and_non_public_dns_answers(monkeypatch, private):
    mock = Mock()
    mock.resolve.side_effect = [
        [SimpleNamespace(address="8.8.8.8")],
        [SimpleNamespace(address=private)],
    ]
    monkeypatch.setattr(dns.resolver, "Resolver", lambda: mock)
    with pytest.raises(scope.ScopeError, match="non_public"):
        scope.resolve_public("example.com", 3)


def test_localhost_suffix_not_resolved(monkeypatch):
    mock = Mock()
    monkeypatch.setattr(dns.resolver, "Resolver", mock)
    with pytest.raises(scope.ScopeError):
        scope.resolve_public("app.localhost", 3)
    mock.assert_not_called()


def test_connect_uses_checked_numeric_address(monkeypatch):
    monkeypatch.setattr(scope, "resolve_public", lambda host, timeout: ["8.8.8.8"])
    sock = Mock()
    maker = Mock(return_value=sock)
    monkeypatch.setattr(socket, "socket", maker)
    assert scope.connect_public("example.com", 1) == (sock, "8.8.8.8")
    sock.connect.assert_called_once_with(("8.8.8.8", 443))
    assert 0 < sock.settimeout.call_args.args[0] <= 1


def test_tls_keeps_certificate_verification_and_uses_original_hostname(monkeypatch):
    raw = MagicMock()
    context = MagicMock()
    monkeypatch.setattr(tls, "connect_public", lambda host, timeout: (raw, "8.8.8.8"))
    monkeypatch.setattr(tls.ssl, "create_default_context", lambda: context)
    conn = context.wrap_socket.return_value.__enter__.return_value
    expiry = datetime.now(UTC) + timedelta(days=10, hours=1)
    conn.getpeercert.return_value = {
        "notAfter": expiry.strftime("%b %d %H:%M:%S %Y GMT"),
        "subjectAltName": (("DNS", "example.com"),),
    }
    conn.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    conn.version.return_value = "TLSv1.3"
    result = tls.analyze_tls("example.com")
    context.wrap_socket.assert_called_once_with(raw, server_hostname="example.com")
    assert result["days_until_expiry"] == 10
    assert result["san"] == ["example.com"]
