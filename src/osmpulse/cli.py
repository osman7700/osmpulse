import argparse
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from osmpulse import __version__
from osmpulse.core.batch import MAX_BATCH_DOMAINS, read_domain_list
from osmpulse.core.engine import scan_domain
from osmpulse.core.models import ScanReport
from osmpulse.reporting.render import save_reports

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osmpulse", description="Passive-first SOC domain posture observations"
    )
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("domain", nargs="?", help="Exact domain name to assess")
    targets.add_argument(
        "--domains-file",
        type=Path,
        metavar="PATH",
        help=f"DNS-only batch: UTF-8 file of up to {MAX_BATCH_DOMAINS} exact domain names",
    )
    parser.add_argument(
        "--timeout", type=float, default=5.0, help="Network timeout in seconds (default: 5)"
    )
    http = parser.add_mutually_exclusive_group()
    http.add_argument("--http", action="store_true", help="Opt in to a direct HTTPS request")
    http.add_argument("--no-http", dest="http", action="store_false", help=argparse.SUPPRESS)
    parser.add_argument("--tls", action="store_true", help="Opt in to a direct TLS handshake")
    parser.add_argument(
        "--follow-redirects", action="store_true", help="Allow bounded HTTPS redirects within scope"
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="Add an exact host to redirect scope; repeatable",
    )
    provider = parser.add_mutually_exclusive_group()
    provider.add_argument(
        "--virustotal", action="store_true", help="Opt in to sharing the domain with VirusTotal"
    )
    provider.add_argument(
        "--no-virustotal", dest="virustotal", action="store_false", help=argparse.SUPPRESS
    )
    parser.set_defaults(http=False, virustotal=False)
    parser.add_argument("--out-dir", default="reports", help="Report output directory")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--no-save", action="store_true", help="Do not write report files")
    output.add_argument(
        "--csv", action="store_true", help="Add a CSV summary to the default reports"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def show_report(report: ScanReport) -> None:
    console.print(
        Panel.fit(
            f"[bold cyan]OsmPulse[/bold cyan] [dim]v{__version__}[/dim]\n"
            f"Target: [bold]{report.target}[/bold]\n"
            f"Triage: [bold]{report.risk_score}/100[/bold] ({report.risk_level})",
            border_style="cyan",
        )
    )
    table = Table(title="Collection summary")
    table.add_column("Module", style="cyan")
    table.add_column("Result")
    counts = ", ".join(f"{kind}={len(report.dns.get(kind, []))}" for kind in ("A", "AAAA", "MX"))
    table.add_row("DNS", counts if report.dns else "unavailable")
    email = report.dns.get("email_security", {})
    for name in ("SPF", "DMARC"):
        policy = email.get(name.lower(), {})
        suffix = (
            f"; {len(policy.get('notes', []))} note(s) in report" if policy.get("notes") else ""
        )
        table.add_row(name, Text(f"{policy.get('status', 'unknown')}{suffix}"))
    table.add_row("TLS", Text(str(report.tls.get("tls_version", report.tls["status"]))))
    table.add_row("HTTP", str(report.http.get("status_code", report.http["status"])))
    table.add_row("VirusTotal", report.virustotal["status"])
    table.add_row("Findings", str(len(report.findings)))
    console.print(table)
    for finding in report.findings:
        console.print(
            Text(f"• [{finding.status}; {finding.confidence} confidence] {finding.title}")
        )
    if report.errors:
        console.print("[bold yellow]Collection notes[/bold yellow]")
        for error in report.errors:
            console.print(Text(f"• {error}"))
    for label, query in report.splunk_queries.items():
        if query:
            console.print(Panel(Text(query), title=label, border_style="blue"))


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.domains_file is not None:
        if args.http or args.tls or args.virustotal or args.follow_redirects or args.allow_host:
            parser.error("--domains-file is DNS-only; direct checks and providers are unavailable")
        try:
            domains = read_domain_list(args.domains_file)
        except (OSError, ValueError) as exc:
            parser.error(f"Unable to read domain list: {exc}")
    else:
        domains = (args.domain,)
    if args.virustotal:
        load_dotenv(Path.cwd() / ".env")
    for domain in domains:
        try:
            report = scan_domain(
                domain,
                timeout=args.timeout,
                include_http=args.http,
                include_tls=args.tls,
                include_virustotal=args.virustotal,
                follow_redirects=args.follow_redirects,
                allowed_hosts=tuple(args.allow_host),
            )
        except ValueError as exc:
            parser.error(str(exc))
        show_report(report)
        if not args.no_save:
            try:
                paths = save_reports(report, args.out_dir, include_csv=args.csv)
            except OSError as exc:
                parser.exit(1, f"Unable to save reports: {exc.strerror or type(exc).__name__}\n")
            for label, path in zip(("JSON", "Markdown", "CSV")[: len(paths)], paths, strict=True):
                console.print(Text(f"Saved {label}: {path}"))


if __name__ == "__main__":
    main()
