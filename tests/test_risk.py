from osmpulse.core.models import ScanReport
from osmpulse.core.risk import calculate_risk


def new_report(**kwargs):
    return ScanReport(target="example.com", scanned_at="2026-12-24T13:00:00+00:00", **kwargs)


def test_unknown_and_skipped_are_not_scored():
    report = new_report(
        virustotal={"status": "not_configured", "last_analysis_stats": {"malicious": 5}}
    )
    assert calculate_risk(report) == (0, "Unknown", [])
    assert report.checks["virustotal"] == "not_evaluated"
    assert report.checks["spf"] == "unknown"


def test_absence_and_weakness_are_distinct():
    report = new_report(
        dns={
            "email_security": {
                "spf": {"status": "missing", "records": []},
                "dmarc": {"status": "weak", "policy": "none", "records": ["v=DMARC1; p=none"]},
            }
        }
    )
    score, level, findings = calculate_risk(report)
    assert (score, level) == (5, "Low")
    assert [f.points for f in findings] == [0, 5]
    assert [f.status for f in findings] == ["observed", "observed"]
    assert findings[1].evidence["policy"] == "none"


def test_redirect_response_does_not_create_a_csp_finding():
    report = new_report(
        http={
            "status": "observed",
            "status_code": 307,
            "security_headers": {"content-security-policy": {"present": False}},
        }
    )
    assert calculate_risk(report)[2] == []
    assert report.checks["http.content-security-policy"] == "unknown"


def test_final_html_header_observation_is_advisory_and_specific():
    report = new_report(
        http={
            "status": "observed",
            "status_code": 200,
            "final_url": "https://example.com/path",
            "content_type": "text/html; charset=UTF-8",
            "security_headers": {"content-security-policy": {"present": False}},
        }
    )
    score, _, findings = calculate_risk(report)
    assert score == 0
    assert findings[0].evidence["url"] == "https://example.com/path"
    assert findings[0].status == "observed"
    report.http["content_type"] = "application/json"
    assert calculate_risk(report)[2] == []
    assert report.checks["http.content-security-policy"] == "not_applicable"


def test_confirmed_expiry_and_provider_signal_are_separate():
    report = new_report(
        tls={"status": "observed", "days_until_expiry": 12},
        virustotal={"status": "ok", "last_analysis_stats": {"malicious": 10, "suspicious": 30}},
    )
    score, level, findings = calculate_risk(report)
    assert (score, level) == (75, "High")
    assert report.checks["tls_expiry"] == "confirmed"
    assert [f.status for f in findings] == ["confirmed", "observed", "observed"]
