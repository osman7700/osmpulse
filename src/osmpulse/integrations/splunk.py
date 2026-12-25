import ipaddress

from osmpulse.core.validation import normalize_domain


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_splunk_queries(domain: str, ips: list[str] | None = None) -> dict[str, str | None]:
    domain = normalize_domain(domain)
    raw_addresses = set()
    for value in ips or []:
        if not isinstance(value, str) or "%" in value:
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        raw_addresses.add(str(address))
    addresses = sorted(raw_addresses)
    domain_filter = (
        f"observed_domain={_quote(domain)} OR like(observed_domain, {_quote('%.' + domain)})"
    )
    domain_fields = (
        '| eval observed_domain=rtrim(lower(coalesce(query, url_domain, domain, dest)), ".")'
    )
    summary = (
        '| eval src_ip=coalesce(src_ip, "(not recorded)"), '
        'dest_ip=coalesce(dest_ip, "(not recorded)"), '
        'observed_domain=coalesce(observed_domain, "(not recorded)")\n'
        "| stats count min(_time) AS first_seen max(_time) AS last_seen "
        "BY src_ip dest_ip observed_domain\n| sort -count"
    )
    domain_query = f"index=*\n{domain_fields}\n| where {domain_filter}\n{summary}"
    if not addresses:
        return {"domain_hunt": domain_query, "ip_hunt": None, "ioc_correlation": None}
    # cidrmatch also handles differently compressed text forms of the same IPv6 address.
    ip_filter = " OR ".join(
        f"cidrmatch({_quote(str(ipaddress.ip_network(address)))}, {field})"
        for address in addresses
        for field in ("src_ip", "dest_ip")
    )
    ip_query = f"index=*\n{domain_fields}\n| where {ip_filter}\n{summary}"
    correlation = f"index=*\n{domain_fields}\n| where ({domain_filter}) OR ({ip_filter})\n{summary}"
    return {"domain_hunt": domain_query, "ip_hunt": ip_query, "ioc_correlation": correlation}
