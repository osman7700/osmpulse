import json
import ssl
from unittest.mock import Mock

import dns.exception
import pytest

from osmpulse.cli import build_parser
from osmpulse.core import engine
from osmpulse.reporting.render import save_reports


def test_dns_only_default_and_versioned_reports(monkeypatch, tmp_path):
    dns = Mock(return_value={"A": ["192.0.2.1"], "email_security": {"spf": {"status": "missing"}}})
    monkeypatch.setattr(engine, "analyze_dns", dns)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake-test-key")
    active = [Mock() for _ in range(3)]
    for name, mock in zip(("analyze_http", "analyze_tls", "lookup_domain"), active, strict=True):
        monkeypatch.setattr(engine, name, mock)
    report = engine.scan_domain("Example.com.")
    dns.assert_called_once_with("example.com", timeout=5)
    for mock in active:
        mock.assert_not_called()
    json_path, md_path = save_reports(report, tmp_path)
    data = json.loads(json_path.read_text())
    assert data["schema_version"] == "2.0"
    assert set(data) == {
        "target",
        "scanned_at",
        "schema_version",
        "risk_score",
        "risk_level",
        "dns",
        "tls",
        "http",
        "virustotal",
        "checks",
        "findings",
        "errors",
        "splunk_queries",
    }
    assert data["tls"]["status"] == "not_evaluated"
    assert data["findings"][0]["confidence"] == "medium"
    assert data["splunk_queries"]["ioc_correlation"]
    assert "## Check coverage" in md_path.read_text()
    assert json_path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        save_reports(report, tmp_path)
    assert json.loads(json_path.read_text()) == data


def test_provider_failure_does_not_remove_other_collected_evidence(monkeypatch):
    monkeypatch.setattr(engine, "analyze_dns", Mock(side_effect=dns.exception.Timeout))
    cert_failure = ssl.SSLCertVerificationError("mock certificate verification failure")
    cert_failure.verify_code = 10
    monkeypatch.setattr(engine, "analyze_tls", Mock(side_effect=cert_failure))
    monkeypatch.setattr(engine, "lookup_domain", Mock(return_value={"status": "rate_limited"}))
    report = engine.scan_domain("example.com", include_tls=True, include_virustotal=True)
    assert report.checks["tls_expiry"] == "unknown"
    assert report.tls["verify_code"] == 10
    assert report.virustotal["status"] == "rate_limited"
    assert len(report.errors) == 3
    assert report.risk_score == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": float("nan")},
        {"timeout": 31},
        {"timeout": 0},
        {"follow_redirects": True},
        {"allowed_hosts": ("www.example.org",)},
        {"follow_redirects": True, "include_http": True, "allowed_hosts": ("https://example.org",)},
    ],
)
def test_invalid_scope_and_timeout_fail_before_collection(monkeypatch, kwargs):
    dns = Mock()
    monkeypatch.setattr(engine, "analyze_dns", dns)
    with pytest.raises(ValueError):
        engine.scan_domain("example.com", **kwargs)
    dns.assert_not_called()


def test_cli_opt_ins_and_old_opt_outs():
    parser = build_parser()
    default = parser.parse_args(["example.com"])
    assert not default.http and not default.tls and not default.virustotal
    explicit = parser.parse_args(["example.com", "--http", "--tls", "--virustotal"])
    assert explicit.http and explicit.tls and explicit.virustotal
    skipped = parser.parse_args(["example.com", "--no-http", "--no-virustotal"])
    assert not skipped.http and not skipped.virustotal
