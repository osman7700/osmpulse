"""Generate offline examples from synthetic observations; does not do DNS or HTTP."""

import argparse
from pathlib import Path

from osmpulse.analyzers.email_policy import observe_policy
from osmpulse.core.models import ScanReport
from osmpulse.core.risk import calculate_risk
from osmpulse.integrations.splunk import build_splunk_queries
from osmpulse.reporting.render import save_reports


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    address = "192.0.2.42"
    target = "mail.example.test"
    spf = "v=spf1 ip4:192.0.2.0/24 include:sender.example.test -all"
    dmarc = "v=DMARC1; p=none; adkim=s; rua=mailto:dmarc@example.test"
    report = ScanReport(
        target=target,
        scanned_at="2026-06-01T12:00:00+00:00",
        dns={
            "A": [address],
            "AAAA": [],
            "MX": [],
            "dnssec": {"local_chain_validation": "not_evaluated"},
            "email_security": {
                "spf": observe_policy({"status": "present", "records": [spf]}, "spf"),
                "dmarc": observe_policy({"status": "present", "records": [dmarc]}, "dmarc"),
            },
        },
        splunk_queries=build_splunk_queries(target, [address]),
    )
    report.risk_score, report.risk_level, report.findings = calculate_risk(report)
    for path in save_reports(report, args.output, include_csv=True):
        print(path)


if __name__ == "__main__":
    main()
