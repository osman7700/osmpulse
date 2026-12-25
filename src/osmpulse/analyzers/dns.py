from typing import Any

import dns.exception
import dns.flags
import dns.resolver

from osmpulse.analyzers.email_policy import observe_policy as _policy

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DS", "DNSKEY")


def _lookup(resolver: dns.resolver.Resolver, name: str, kind: str) -> dict[str, Any]:
    result: dict[str, Any] = {"name": name, "status": "absent", "records": [], "ttl": None}
    try:
        answer = resolver.resolve(name + ".", kind, raise_on_no_answer=False, search=False)
        result["resolver_ad"] = bool(answer.response.flags & dns.flags.AD)
        if answer.rrset is not None:
            result.update(
                status="present",
                ttl=answer.rrset.ttl,
                records=[
                    b"".join(item.strings).decode("utf-8", errors="replace")
                    if kind == "TXT"
                    else item.to_text()
                    for item in answer
                ],
            )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        result["reason"] = type(exc).__name__
    except dns.exception.DNSException as exc:
        result.update(status="unknown", reason=type(exc).__name__)
    return result


def analyze_dns(domain: str, timeout: float = 4.0) -> dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
    resolver.flags = dns.flags.RD | dns.flags.AD
    lookups = {kind: _lookup(resolver, domain, kind) for kind in RECORD_TYPES}
    dmarc = _lookup(resolver, f"_dmarc.{domain}", "TXT")
    lookups["DMARC_TXT"] = dmarc
    return {
        **{kind: lookups[kind]["records"] for kind in RECORD_TYPES},
        "lookups": lookups,
        "dnssec": {
            "ds_status": lookups["DS"]["status"],
            "dnskey_status": lookups["DNSKEY"]["status"],
            "local_chain_validation": "not_evaluated",
        },
        "email_security": {"spf": _policy(lookups["TXT"], "spf"), "dmarc": _policy(dmarc, "dmarc")},
        "_errors": [
            f"{kind}: {lookup['reason']}"
            for kind, lookup in lookups.items()
            if lookup["status"] == "unknown"
        ],
    }
