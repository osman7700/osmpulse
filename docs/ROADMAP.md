# Roadmap

## v0.3.0

- Deeper exact-name SPF/DMARC observations, without recursive policy evaluation.
- Optional one-row CSV summary per domain and a bounded, sequential DNS-only batch mode.
- Offline report example and a manual synthetic Splunk smoke test.
- SPDX license metadata and included MIT license file.

## Boundaries and remaining work

- No port scanning or subdomain enumeration. OsmPulse stays focused on posture and evidence for explicitly supplied names.
- Reporting of DS/DNSKEY presence and the resolver AD flag is unchanged. OsmPulse does not do local DNSSEC chain validation.
- VirusTotal is the only optional reputation provider. Review data exposure, opt-in, source quality and rate limits before considering others.
- Splunk templates still need validation in a real Splunk deployment. The manual example does not replace that check.
- Full mail-policy evaluation is outside the current scope: SPF reference resolution and macros, and DMARC policy discovery and receiver behavior are not validated.
