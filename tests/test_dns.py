from types import SimpleNamespace

import dns.exception
import dns.flags
import dns.resolver
import dns.rrset
import pytest

from osmpulse.analyzers.dns import _policy, analyze_dns


def answer(kind, *values, ttl=300):
    rrset = dns.rrset.from_text("example.com.", ttl, "IN", kind, *values) if values else None

    class Answer:
        response = SimpleNamespace(flags=dns.flags.AD)

        def __init__(self):
            self.rrset = rrset

        def __iter__(self):
            return iter(self.rrset or [])

    return Answer()


def test_dns_metadata_and_exact_domain_policies(monkeypatch):
    class Resolver:
        def use_edns(self, **kwargs):
            assert kwargs["ednsflags"] == dns.flags.DO

        def resolve(self, name, kind, **kwargs):
            assert name.endswith(".") and not kwargs["search"]
            if name.startswith("_dmarc."):
                return answer("TXT", '"v=DMARC1; " "p=none"')
            if kind == "TXT":
                return answer("TXT", '"v=spf1 " "-all"', '"note=v=spf1 +all"')
            if kind == "CAA":
                return answer("CAA", '0 issue "ca.example"', ttl=7200)
            if kind == "DS":
                return answer("DS", "12345 8 2 " + "ab" * 32)
            if kind == "AAAA":
                raise dns.exception.Timeout
            if kind == "CNAME":
                raise dns.resolver.NoAnswer
            return answer(kind)

    monkeypatch.setattr(dns.resolver, "Resolver", Resolver)
    result = analyze_dns("example.com")
    assert result["email_security"]["spf"]["all"] == "-all"
    assert result["email_security"]["dmarc"]["status"] == "weak"
    assert result["email_security"]["dmarc"]["policy"] == "none"
    assert result["lookups"]["CAA"]["ttl"] == 7200
    assert result["lookups"]["CAA"]["resolver_ad"] is True
    assert result["lookups"]["CNAME"]["status"] == "absent"
    assert result["lookups"]["AAAA"]["status"] == "unknown"
    assert result["dnssec"] == {
        "ds_status": "present",
        "dnskey_status": "absent",
        "local_chain_validation": "not_evaluated",
    }


@pytest.mark.parametrize(
    ("kind", "records", "expected"),
    [
        ("spf", ["note=v=spf1 +all"], "missing"),
        ("spf", ["v=spf1 include:example.org +all"], "weak"),
        ("spf", ["v=spf1 -all", "v=spf1 +all"], "multiple"),
        ("dmarc", ["v=DMARC1; p=reject"], "present"),
        ("dmarc", ["v=DMARC1; p=none; p=reject"], "malformed"),
        ("dmarc", ["v=DMARC1; p=not-a-policy"], "malformed"),
    ],
)
def test_policy_classification(kind, records, expected):
    assert _policy({"status": "present", "records": records}, kind)["status"] == expected


def test_policy_timeout_is_not_missing():
    result = _policy({"status": "unknown", "reason": "Timeout"}, "dmarc")
    assert result["status"] == "unknown"
