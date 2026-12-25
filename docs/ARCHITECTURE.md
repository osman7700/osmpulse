# Architecture

- `core/validation.py` normalizes domain names to ASCII, with label and input checks.
- `analyzers/dns.py` queries a recursive resolver, reports TTLs and resolver AD observations, and delegates exact-name SPF/DMARC observations to `analyzers/email_policy.py`, which has no network client and does not expand or follow policy references.
- `analyzers/scope.py` resolves A/AAAA for opt-in direct probes and pins each connection to a checked public peer address. `analyzers/http.py` evaluates allowlisted redirect destinations one hop at a time. `analyzers/tls.py` reads metadata from a verified handshake.
- `intelligence/virustotal.py` is opt-in and uses a separate fixed HTTPS API host with a response size cap; it will not follow redirects or include the key in reports.
- `core/engine.py` manages collection and records expected failures. `core/risk.py` translates collection into check coverage, findings, and heuristic triage.
- `integrations/splunk.py` generates independent domain and IP hunts and an OR-based IOC template. The CLI does not connect to Splunk.
- `core/batch.py` preflights a bounded file of exact names. `cli.py` runs those names sequentially in DNS-only mode.
- `reporting/render.py` writes schema 2.0 JSON and Markdown, plus an optional CSV summary that omits raw evidence and guards against spreadsheet formulas. Each report set uses exclusive file creation.

## Data flow and boundaries

Batch mode is DNS-only and does not load provider credentials. Default execution goes from user input to the recursive resolver, then to local reports. Explicit direct probes add validated remote HTTPS hosts. The optional reputation lookup sends the domain to VirusTotal and authenticates only to that provider. Neither direct probing nor sharing with VirusTotal is implied by the presence of credentials. Remote DNS and HTTP content is evidence, not a policy instruction or proof of compromise.
