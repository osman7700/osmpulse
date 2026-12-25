from osmpulse.analyzers.http import SECURITY_HEADERS
from osmpulse.core.models import Finding, ScanReport


def calculate_risk(report: ScanReport) -> tuple[int, str, list[Finding]]:
    findings: list[Finding] = []
    checks = report.checks
    checks.clear()
    email = report.dns.get("email_security", {})
    for kind in ("spf", "dmarc"):
        policy = email.get(kind, {})
        state = policy.get("status", "unknown")
        checks[kind] = "unknown" if state == "unknown" else "observed"
        evidence = {
            "lookup": report.target if kind == "spf" else f"_dmarc.{report.target}",
            **policy,
        }
        if state == "missing":
            findings.append(
                Finding(
                    kind,
                    "info",
                    f"No {kind.upper()} policy observed at queried name",
                    "An exact-name TXT lookup did not show a policy. Email use or any inherited "
                    "policy was not determined.",
                    "Verify domain use and applicable policy before treating this as a gap.",
                    "observed",
                    "medium",
                    evidence,
                )
            )
        elif state in {"weak", "multiple", "malformed"}:
            findings.append(
                Finding(
                    kind,
                    "low",
                    f"{kind.upper()} policy needs review: {state}",
                    "The exact-name TXT lookup showed a permissive setting or a policy format concern. "
                    "This is a posture observation, not a verified vulnerability.",
                    "Review the exact-name record and verify actual mail behavior before making changes.",
                    "observed",
                    "medium",
                    evidence,
                    5,
                )
            )

    days = report.tls.get("days_until_expiry")
    tls_status = report.tls.get("status")
    checks["tls_expiry"] = (
        "confirmed"
        if tls_status == "observed" and type(days) is int
        else "not_evaluated"
        if tls_status == "not_evaluated"
        else "unknown"
    )
    if checks["tls_expiry"] == "confirmed" and 0 <= days <= 30:
        findings.append(
            Finding(
                "tls_expiry",
                "medium",
                "TLS certificate expires soon",
                f"The verified certificate expires in about {days} full day(s).",
                "Renew before expiry and verify automated renewal.",
                "confirmed",
                "high",
                {"days_until_expiry": days, "peer_ip": report.tls.get("peer_ip")},
                10,
            )
        )

    http = report.http
    code = http.get("status_code", 0)
    content_type = (http.get("content_type") or "").partition(";")[0].strip().lower()
    for name, recommendation in SECURITY_HEADERS.items():
        key = f"http.{name}"
        if http.get("status") == "not_evaluated":
            checks[key] = "not_evaluated"
        elif not http.get("final_url"):
            checks[key] = "unknown"
        elif (
            not 200 <= code < 300
            or code == 204
            or content_type not in {"text/html", "application/xhtml+xml"}
        ):
            checks[key] = "not_applicable"
        elif name not in http.get("security_headers", {}):
            checks[key] = "unknown"
        else:
            checks[key] = "observed"
            if not http["security_headers"][name]["present"]:
                findings.append(
                    Finding(
                        key,
                        "info",
                        f"HTTP header not observed: {name}",
                        "This applies to the sampled HTML response only.",
                        recommendation,
                        "observed",
                        "medium",
                        {"header": name, "url": http["final_url"], "status_code": code},
                    )
                )

    vt_status = report.virustotal.get("status")
    checks["virustotal"] = (
        "observed"
        if vt_status == "ok"
        else "not_evaluated"
        if vt_status in {"not_configured", "not_evaluated"}
        else "unknown"
    )
    if vt_status == "ok":
        stats = report.virustotal.get("last_analysis_stats", {})
        for key, severity, weight, limit in (
            ("malicious", "high", 10, 50),
            ("suspicious", "medium", 3, 15),
        ):
            count = stats.get(key)
            if type(count) is int and count > 0:
                findings.append(
                    Finding(
                        "virustotal",
                        severity,
                        f"VirusTotal {key} detections reported",
                        f"VirusTotal reported {count} {key} detection(s).",
                        "Corroborate with internal telemetry and additional sources.",
                        "observed",
                        "medium",
                        {
                            "count": count,
                            "category": key,
                            "last_analysis_date": report.virustotal.get("last_analysis_date"),
                        },
                        min(limit, count * weight),
                    )
                )

    score = min(100, sum(f.points for f in findings))
    level = next(
        (
            name
            for threshold, name in ((80, "Critical"), (60, "High"), (30, "Medium"), (1, "Low"))
            if score >= threshold
        ),
        "Unknown",
    )
    return score, level, findings
