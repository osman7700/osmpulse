"""Exact-name policy observations only. Never expand or query policy references."""

import ipaddress
import re
from typing import Any

_SPF_VERSION = re.compile(r"^v=spf1(?: |$)", re.IGNORECASE)
_DMARC_VERSION = re.compile(r"^v[ \t]*=[ \t]*dmarc1(?:[ \t]*;|[ \t]*$)", re.IGNORECASE)
_MODIFIER = re.compile(r"([A-Za-z][A-Za-z0-9_.-]*)=(.*)")
_MECHANISM = re.compile(r"([+?~-]?)([A-Za-z][A-Za-z0-9]*)(.*)")
_LOOKUP_TERMS = {"a", "mx", "ptr", "include", "exists"}
_POLICY_VALUES = {"none", "quarantine", "reject"}
_DMARC_ENUMS = {
    "p": _POLICY_VALUES,
    "sp": _POLICY_VALUES,
    "np": _POLICY_VALUES,
    "adkim": {"r", "s"},
    "aspf": {"r", "s"},
    "t": {"y", "n"},
    "psd": {"y", "n", "u"},
}


def observe_policy(data: dict[str, Any], kind: str) -> dict[str, Any]:
    if data["status"] == "unknown":
        return {"status": "unknown", "reason": data["reason"], "records": []}
    pattern = _SPF_VERSION if kind == "spf" else _DMARC_VERSION
    records = [record for record in data["records"] if pattern.match(record)]
    if not records:
        return {"status": "missing", "records": []}
    if len(records) != 1:
        return {"status": "multiple", "records": records}
    details = _spf(records[0]) if kind == "spf" else _dmarc(records[0])
    return {"records": records, **details}


def _ip_term_ok(name: str, spec: str) -> bool:
    if not spec.startswith(":") or not re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9]+)?", spec[1:]):
        return False
    try:
        return ipaddress.ip_interface(spec[1:]).version == int(name[-1])
    except ValueError:
        return False


def _address_term_ok(spec: str) -> bool:
    # Macro strings are not expanded or fully checked by this observer.
    if spec.startswith(":") and "%" in spec:
        return len(spec) > 1
    parts = re.fullmatch(r"(?::([^/]+))?(?:/([0-9]{1,2}))?(?://([0-9]{1,3}))?", spec)
    return bool(
        parts
        and (parts[2] is None or int(parts[2]) <= 32)
        and (parts[3] is None or int(parts[3]) <= 128)
    )


def _spf(record: str) -> dict[str, Any]:
    lint: list[str] = []
    invalid: list[str] = []
    mechanisms: list[dict[str, Any]] = []
    modifiers: dict[str, str] = {}
    all_term = None
    include_specs: list[str] = []
    lookups = 0
    if not record.isascii() or any(not 32 <= ord(ch) <= 126 for ch in record):
        invalid.append("non_printable_or_non_ascii")
    for term in filter(None, record.split(" ")[1:]):
        modifier = _MODIFIER.fullmatch(term)
        if modifier:
            name, value = modifier[1].lower(), modifier[2]
            if name in {"redirect", "exp"} and (not value or name in modifiers):
                invalid.append(f"invalid_or_duplicate_modifier:{name}")
            modifiers.setdefault(name, value)
            continue
        mechanism = _MECHANISM.fullmatch(term)
        if not mechanism:
            invalid.append("invalid_mechanism_token")
            continue
        qualifier, name, spec = mechanism[1], mechanism[2].lower(), mechanism[3]
        reachable = all_term is None
        if name == "all":
            valid = not spec
            if valid and reachable:
                all_term = qualifier + "all"
        elif name in {"ip4", "ip6"}:
            valid = _ip_term_ok(name, spec)
        elif name in {"a", "mx"}:
            valid = _address_term_ok(spec)
        elif name in {"include", "exists", "ptr"}:
            valid = (spec.startswith(":") and len(spec) > 1) or (name == "ptr" and not spec)
        else:
            invalid.append("unknown_mechanism")
            continue
        if not valid:
            invalid.append(f"invalid_mechanism:{name}")
            continue
        mechanisms.append({"name": name, "qualifier": qualifier or "+", "before_all": reachable})
        if not reachable:
            if "mechanisms_after_all" not in lint:
                lint.append("mechanisms_after_all")
            continue
        lookups += name in _LOOKUP_TERMS
        if name == "include":
            include_specs.append(spec[1:])
        if name == "ptr" and "ptr_mechanism" not in lint:
            lint.append("ptr_mechanism")
    redirect = modifiers.get("redirect")
    if all_term is None:
        if redirect is not None:
            lookups += 1
        else:
            lint.append("no_explicit_fallback")
    elif redirect is not None:
        lint.append("redirect_ignored_with_all")
    if lookups > 10:
        lint.append("more_than_10_lookup_terms_in_record")
    fallback = {
        "all": "pass",
        "+all": "pass",
        "-all": "fail",
        "~all": "softfail",
        "?all": "neutral",
        None: "redirect" if redirect is not None else "neutral",
    }[all_term]
    return {
        "status": "malformed" if invalid else "weak" if fallback == "pass" else "present",
        "all": all_term,
        "has_redirect": redirect is not None,
        "redirect": redirect,
        "fallback": None if invalid else fallback,
        "mechanisms": mechanisms,
        "include_specs": include_specs,
        "top_level_lookup_terms": lookups,
        "issues": invalid,
        "notes": lint,
        "evaluation": "syntax_only_no_macro_expansion_or_reference_lookups",
    }


def _dmarc(record: str) -> dict[str, Any]:
    invalid: list[str] = []
    notes: list[str] = []
    tags: dict[str, str] = {}
    version, *segments = record.split(";")
    if not re.fullmatch(r"v[ \t]*=[ \t]*DMARC1[ \t]*", version):
        invalid.append("nonstandard_version_syntax")
    for index, segment in enumerate(segments):
        if index == len(segments) - 1 and not segment.strip(" \t"):
            continue
        tag = re.fullmatch(r"[ \t]*([A-Za-z]+)[ \t]*=[ \t]*([ -~]+)", segment)
        if tag is None or not tag[2].strip(" "):
            invalid.append("invalid_tag_syntax")
            continue
        key, value = tag[1], tag[2].strip(" ")
        if key == "v" or key in tags:
            invalid.append("duplicate_tag")
            continue
        tags[key] = value
    for key, values in _DMARC_ENUMS.items():
        if key in tags and tags[key] not in values:
            invalid.append(f"invalid_tag_value:{key}")
    for key in ("rua", "ruf"):
        if key in tags and any(not uri.strip() for uri in tags[key].split(",")):
            invalid.append(f"empty_reporting_destination:{key}")
    if "fo" in tags:
        options = tags["fo"].split(":")
        if (
            len(set(options)) != len(options)
            or {"0", "1"} <= set(options)
            or not set(options) <= {"0", "1", "d", "s"}
        ):
            invalid.append("invalid_tag_value:fo")
    if "pct" in tags:
        notes.append("legacy_pct_not_interpreted_under_rfc9989")
    if "p" not in tags:
        notes.append("p_not_published_default_none_under_rfc9989")
    if tags.get("t") == "y":
        notes.append("receiver_test_mode_requested")
    disposition = tags.get("p", "none")
    return {
        "status": "malformed" if invalid else "weak" if disposition == "none" else "present",
        "policy": disposition,
        "subdomain_policy": tags.get("sp"),
        "nonexistent_subdomain_policy": tags.get("np"),
        "dkim_alignment": tags.get("adkim", "r"),
        "spf_alignment": tags.get("aspf", "r"),
        "test_mode": tags.get("t", "n"),
        "aggregate_reporting": "rua" in tags,
        "failure_reporting": "ruf" in tags,
        "issues": invalid,
        "notes": notes,
        "evaluation": "exact_name_no_inheritance_or_receiver_simulation",
    }
