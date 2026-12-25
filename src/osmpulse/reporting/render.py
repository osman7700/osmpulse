import csv
import io
import json
import os
from hashlib import sha256
from pathlib import Path

from osmpulse.core.models import ScanReport
from osmpulse.core.validation import normalize_domain


def _json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False)


def to_json(report: ScanReport) -> str:
    return _json(report.to_dict()) + "\n"


def to_markdown(report: ScanReport) -> str:
    lines = [
        f"# OsmPulse Investigation Report: `{report.target}`",
        "",
        f"- Collected: `{report.scanned_at}`",
        f"- Report schema: `{report.schema_version}`",
        f"- Triage score: **{report.risk_score}/100 ({report.risk_level})**",
        "",
        "> A heuristic score, not a safety or vulnerability verdict. Review coverage and evidence.",
        "",
        "## Check coverage",
        "",
        "| Check | Status |",
        "| --- | --- |",
        *(f"| `{check}` | `{status}` |" for check, status in report.checks.items()),
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines.append("No findings were triggered by the available evidence.")
    for finding in report.findings:
        lines += [
            f"### [{finding.severity.upper()}] {finding.title}",
            "",
            f"Status: `{finding.status}`. Confidence: `{finding.confidence}`. Points: {finding.points}.",
            "",
            finding.detail,
            "",
            f"**Recommendation:** {finding.recommendation}",
            "",
            "```json",
            _json(finding.evidence),
            "```",
            "",
        ]
    for label, data in (
        ("DNS", report.dns),
        ("TLS", report.tls),
        ("HTTP", report.http),
        ("VirusTotal", report.virustotal),
    ):
        lines += [f"## {label}", "", "```json", _json(data), "```", ""]
    lines += ["## Collection notes", ""]
    lines.extend([f"- {note}" for note in report.errors] or ["- None reported"])
    lines += [
        "",
        "## Splunk SPL",
        "",
        "Templates only. Set the index/time range and check field mappings.",
        "",
    ]
    for name, query in report.splunk_queries.items():
        lines += [f"### {name}", ""]
        lines += (
            ["```spl", query, "```", ""] if query else ["Not generated: no usable IP data.", ""]
        )
    return "\n".join(lines)


def to_csv(report: ScanReport) -> str:
    """Export one summary row without raw TXT, URLs, or provider response bodies."""
    email = report.dns.get("email_security", {})
    row = {
        "target": report.target,
        "scanned_at": report.scanned_at,
        "report_schema_version": report.schema_version,
        "triage_score": report.risk_score,
        "triage_level": report.risk_level,
        "dns_a_count": len(report.dns.get("A", [])),
        "dns_aaaa_count": len(report.dns.get("AAAA", [])),
        "dns_mx_count": len(report.dns.get("MX", [])),
        "spf_status": email.get("spf", {}).get("status", "unknown"),
        "dmarc_status": email.get("dmarc", {}).get("status", "unknown"),
        "tls_status": report.tls["status"],
        "http_status": report.http["status"],
        "virustotal_status": report.virustotal["status"],
        "findings_count": len(report.findings),
        "collection_notes_count": len(report.errors),
    }
    with io.StringIO(newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(row)
        writer.writerow(_safe_cell(value) for value in row.values())
        return stream.getvalue()


def _safe_cell(value: object) -> object:
    # CSV quoting by itself does not stop spreadsheets from evaluating formulas.
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n"))
        or value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
    ):
        return "'" + value
    return value


def save_reports(
    report: ScanReport, out_dir: str | Path, *, include_csv: bool = False
) -> tuple[Path, ...]:
    out = Path(out_dir)
    stem = normalize_domain(report.target).replace(".", "_")
    if len(stem) > 180:
        stem = f"{stem[:160]}-{sha256(stem.encode()).hexdigest()[:16]}"
    stamp = report.scanned_at.replace(":", "").replace("-", "").replace("+", "_")
    if (
        not stamp
        or len(stamp) > 40
        or not stamp.isascii()
        or any(ch not in "0123456789T._Z" for ch in stamp)
    ):
        raise ValueError("Expected an ISO 8601 collection timestamp")
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    formats = [("json", to_json(report)), ("md", to_markdown(report))]
    if include_csv:
        formats.append(("csv", to_csv(report)))

    # Exclusive creation avoids overwriting a pre-existing file or following a filename symlink.
    def owner_only(path: str, flags: int) -> int:
        return os.open(path, flags, 0o600)

    created = []
    try:
        for suffix, body in formats:
            path = out / f"{stem}-{stamp}.{suffix}"
            with open(path, "x", encoding="utf-8", newline="", opener=owner_only) as stream:
                created.append(path)
                stream.write(body)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return tuple(created)
