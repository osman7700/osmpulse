import ipaddress
import re

_DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)"
)


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Enter a domain name only, for example: example.com")
    value = value.strip().lower()
    if not value or any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 for ch in value):
        raise ValueError("Enter a domain name only, for example: example.com")
    try:
        ipaddress.ip_address(value.removesuffix("."))
    except ValueError:
        pass
    else:
        raise ValueError("This release accepts domain names, not IP addresses.")
    try:
        ascii_domain = value.encode("idna").decode("ascii").removesuffix(".")
        for label in ascii_domain.split("."):
            if label.startswith("xn--"):
                label.encode("ascii").decode("idna")
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain name.") from exc
    if not _DOMAIN_RE.fullmatch(ascii_domain):
        raise ValueError("Invalid domain name.")
    return ascii_domain
