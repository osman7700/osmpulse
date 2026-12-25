import math
import os
import ssl
from datetime import UTC, datetime

import dns.exception

from osmpulse.analyzers.dns import analyze_dns
from osmpulse.analyzers.http import analyze_http
from osmpulse.analyzers.scope import ScopeError
from osmpulse.analyzers.tls import analyze_tls
from osmpulse.core.models import ScanReport
from osmpulse.core.risk import calculate_risk
from osmpulse.core.validation import normalize_domain
from osmpulse.integrations.splunk import build_splunk_queries
from osmpulse.intelligence.virustotal import lookup_domain


def scan_domain(
    target: str,
    timeout: float = 5.0,
    include_http: bool = False,
    include_virustotal: bool = False,
    api_key: str | None = None,
    *,
    include_tls: bool = False,
    follow_redirects: bool = False,
    allowed_hosts: tuple[str, ...] = (),
) -> ScanReport:
    domain = normalize_domain(target)
    if not math.isfinite(timeout) or not 0.5 <= timeout <= 30:
        raise ValueError("--timeout must be between 0.5 and 30 seconds")
    if follow_redirects and not include_http:
        raise ValueError("Following redirects requires --http")
    if allowed_hosts and not follow_redirects:
        raise ValueError("Extra allowed hosts require --follow-redirects")
    allowed_hosts = tuple(normalize_domain(host) for host in allowed_hosts)
    report = ScanReport(target=domain, scanned_at=datetime.now(UTC).isoformat())

    try:
        report.dns = analyze_dns(domain, timeout=timeout)
        report.errors.extend(f"DNS: {err}" for err in report.dns.pop("_errors", []))
    except (dns.exception.DNSException, OSError) as exc:
        report.errors.append(f"DNS analysis failed: {type(exc).__name__}")

    if include_tls:
        try:
            report.tls = analyze_tls(domain, timeout=timeout)
        except ssl.SSLCertVerificationError as exc:
            report.tls = {
                "status": "unknown",
                "reason": "certificate_verification_failed",
                "verify_code": exc.verify_code,
            }
            report.errors.append("TLS: certificate verification failed; expiry not established")
        except (OSError, ScopeError, dns.exception.DNSException) as exc:
            reason = str(exc) if isinstance(exc, ScopeError) else type(exc).__name__
            report.tls = {"status": "unknown", "reason": reason}
            report.errors.append(f"TLS: {reason}")

    if include_http:
        report.http = analyze_http(
            domain, timeout=timeout, follow_redirects=follow_redirects, allowed_hosts=allowed_hosts
        )
        if "stop_reason" in report.http:
            report.errors.append(f"HTTP stopped: {report.http['stop_reason']}")

    if include_virustotal:
        key = api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
        report.virustotal = lookup_domain(domain, key, timeout=timeout)
        if report.virustotal["status"] != "ok":
            report.errors.append(f"VirusTotal: {report.virustotal['status']}")

    report.risk_score, report.risk_level, report.findings = calculate_risk(report)
    report.splunk_queries = build_splunk_queries(
        domain,
        report.dns.get("A", []) + report.dns.get("AAAA", []),
    )
    return report
