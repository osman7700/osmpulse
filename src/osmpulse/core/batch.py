"""Read a bounded, operator-supplied list of exact domain names."""

from pathlib import Path

from osmpulse.core.validation import normalize_domain

MAX_BATCH_DOMAINS = 20
_MAX_BATCH_BYTES = 32 * 1024


def read_domain_list(path: str | Path) -> tuple[str, ...]:
    with Path(path).open("rb") as stream:
        data = stream.read(_MAX_BATCH_BYTES + 1)
    if len(data) > _MAX_BATCH_BYTES:
        raise ValueError("Domain list exceeds 32 KiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Domain list must be UTF-8") from exc
    domains: dict[str, None] = {}
    for number, line in enumerate(text.split("\n"), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            domain = normalize_domain(line)
        except ValueError as exc:
            raise ValueError(f"Invalid domain on line {number}: {exc}") from exc
        domains[domain] = None
        if len(domains) > MAX_BATCH_DOMAINS:
            raise ValueError(f"Domain list may contain at most {MAX_BATCH_DOMAINS} unique names")
    if not domains:
        raise ValueError("Domain list contains no domain names")
    return tuple(domains)
