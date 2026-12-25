# OsmPulse v0.3.0

OsmPulse is a Python CLI for defensive domain posture review. It makes ordinary DNS queries through your configured recursive resolver and generates analyst-readable reports and Splunk search templates. It is not a vulnerability scanner.

## Install and run

From the extracted project folder, with Python 3.11 or later:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
osmpulse --version
osmpulse example.com --no-save
```

Use a domain you own or have permission to assess. `example.com` and `example.org` below are placeholders. Replace them with domains in your authorized scope.

| Command | What it sends |
| --- | --- |
| `osmpulse example.com` | DNS queries through the system's configured recursive resolver. No direct HTTP/TLS and no reputation provider. |
| `osmpulse --domains-file domains.txt --csv` | DNS only, for exact names you list. No direct probes or reputation services. |
| `osmpulse example.com --tls` | DNS plus a direct certificate-verified TLS handshake on port 443. |
| `osmpulse example.com --http` | DNS plus a direct HTTPS request to `/`. Reads response headers only and records redirects without following them. |
| `osmpulse example.com --http --follow-redirects` | Enables up to three HTTPS redirects; only the original exact host is in scope. |
| `osmpulse example.com --http --follow-redirects --allow-host example.org` | Adds the exact named host to redirect scope. Does not add any subdomains or authorize the scope for you. |
| `osmpulse example.com --virustotal` | Sends the domain to VirusTotal when a key is configured. Use only if your data policy permits this disclosure. |

Direct checks accept public DNS answers only, reject the entire address set when any answer is not allowed, and connect to a checked address without a second hostname lookup. They verify the original hostname and certificate, use only HTTPS on port 443, and do not forward authentication headers or cookies. Query-bearing redirects never cross hostnames. `--timeout` ranges from 0.5 to 30 seconds (default 5): it is used per DNS lookup and as a direct connection/redirect budget, with socket timeouts for I/O. It is not a deadline for the entire run. See [Security](docs/SECURITY.md) for deployment limits.

For a DNS-only batch, use `--domains-file PATH` instead of the positional domain. It accepts a UTF-8 text file (32 KiB maximum) with up to 20 unique exact names, one per line. Blank lines and lines beginning with `#` are skipped. The full list is checked before collection; names are normalized and duplicates are removed in input order. Lookups run sequentially, so a slow resolver can make a batch slow. Direct checks and VirusTotal are unavailable in batch mode. An expected DNS failure is recorded for that name and the batch continues. A report write failure stops the command; earlier saved reports remain in place. See [examples](examples/README.md).

For optional VirusTotal, copy `.env.example` to `.env` in the directory where you will run the CLI and fill in `VIRUSTOTAL_API_KEY`, or supply it through your environment. Do not paste the value into chat, command history, reports, or source control. A saved key alone does not turn the lookup on. If a key was exposed, revoke it and create a new one.

## Read a report

Without `--no-save`, OsmPulse saves `<domain>-<timestamp>.json` and `.md` under `reports/` (override with `--out-dir PATH`). Use `--csv` to add a one-row CSV summary per name alongside those files, for spreadsheet sorting without copying raw DNS, URLs or provider responses. `--csv` cannot be combined with `--no-save`. Reports are private investigation artifacts, even though URL queries, fragments, and URL userinfo are omitted or redacted in redirect details. Keep report paths private and review them before sharing.

- DNS lookups distinguish returned records, absent answers, and lookup errors. TTL is the remaining TTL seen at the recursive resolver, not necessarily the original published TTL. DS/DNSKEY presence and the resolver's AD flag are **not** local DNSSEC chain validation. SPF and DMARC checks read the published TXT at the queried names. They do not establish whether a domain sends mail or which policy an actual receiver applies.
- Header findings apply only to a successfully observed HTML response, not to a redirect, another route, or the whole site. A rejected TLS certificate is a verification error; the report does not guess the expiry date.
- A finding includes evidence, confidence, status, and points. `confirmed` means verified for a specific observation, not a confirmed vulnerability. `observed` means evidence was seen but interpretation is limited. `not_evaluated` means skipped, `unknown` means not established, and `not_applicable` means the sampled response is not eligible for that check. Missing SPF/DMARC and missing headers are advisory and score zero. A zero-point `Unknown` outcome is not a safety verdict. Positive scores are heuristic triage, not a compromise probability.
- SPL templates separate `domain_hunt`, `ip_hunt`, and `ioc_correlation` (either IOC may match). Adapt the indexes, time range and field mappings for your Splunk deployment before running. IP-based templates are omitted when DNS yields no valid IPs. Resolving to an IP does not prove ownership; shared infrastructure can produce unrelated matches.

### Read SPF and DMARC policy details

- **SPF:** Reports common syntax issues, duplicate records, mechanisms and qualifiers, the fallback, and the `include` and `redirect` references encountered before termination or defined as a modifier. `top_level_lookup_terms` is a static count of potential DNS-triggering terms in that record, not a measured lookup count or proof of an SPF error. It does not expand macros, follow references, or evaluate a sender or message. See [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.txt).
- **DMARC:** Reports the exact-name `p`, `sp`, `np`, alignment and `t` settings plus the presence of reporting tags. The report distinguishes policy review issues from observations. Under [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.txt), an otherwise valid record without `p` defaults to `none`, `t=y` signals test mode, and legacy `pct` is noted without interpreting it. OsmPulse does not walk the DNS tree for inherited policy, validate reporting endpoints, or emulate a mail receiver. A `present` SPF/DMARC status is not a full standards validation or a security claim.

### Updating from v0.2

Single-domain usage, the default JSON and Markdown files, and the JSON schema `2.0` top-level shape are unchanged. Email policy details under `dns.email_security` are additive; SPF/DMARC status classification may change as a result of the new parsing. CSV and DNS-only batch mode are optional. A copy of the source tree and a separate virtual environment make it easy to compare the versions.

### Updating from v0.1

Python 3.11 or later is now required so the project can use a patched dnspython release. Run `python3 --version` before creating your virtual environment. If the existing environment is on Python 3.10, create a new environment with Python 3.11+ rather than downgrading dnspython.

HTTPS/TLS and VirusTotal previously ran by default; now use explicit opt-in flags. JSON schema `2.0` replaces `splunk_query` with `splunk_queries` and adds per-check coverage and finding evidence states. The root DNS record lists remain available; per-query records, TTLs, and status are under `dns.lookups`.

## Development

```bash
python -m pip install '.[dev]'
pytest -q
ruff check .
ruff format --check .
bandit -r src
```

The tests use mocked data and block real network sockets. See [Contributing](CONTRIBUTING.md), [Architecture](docs/ARCHITECTURE.md) and [Roadmap](docs/ROADMAP.md). Licensed under [MIT](LICENSE).
