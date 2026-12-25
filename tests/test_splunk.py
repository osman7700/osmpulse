import pytest

from osmpulse.integrations.splunk import build_splunk_queries


def test_queries_keep_domain_and_ip_hunts_independent():
    queries = build_splunk_queries(
        "Example.COM.",
        ["192.0.2.1", "2001:db8::1", "2001:0db8:0:0::1", "bad", "999.1.2.3", "fe80::1%eth0"],
    )
    domain, ips, correlation = (
        queries[key] for key in ("domain_hunt", "ip_hunt", "ioc_correlation")
    )
    assert "example.com" in domain and "192.0.2.1" not in domain
    assert 'cidrmatch("192.0.2.1/32", src_ip)' in ips
    assert ips.count('"2001:db8::1/128"') == 2
    assert all(value not in ips for value in ("999", "bad", "eth0", "example.com"))
    assert ") OR (cidrmatch(" in correlation
    assert correlation.count("| where") == 1


def test_ip_queries_absent_without_valid_ip_data():
    queries = build_splunk_queries("example.com", ["invalid"])
    assert queries["ip_hunt"] is None and queries["ioc_correlation"] is None


def test_domain_invalid_for_query_builder():
    with pytest.raises(ValueError):
        build_splunk_queries('example.com"')
