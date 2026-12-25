import pytest

from osmpulse.analyzers.email_policy import observe_policy


def observe(kind, *records):
    return observe_policy({"status": "present", "records": records}, kind)


def test_spf_preserves_order_qualifiers_and_references_without_expanding_them():
    result = observe(
        "spf",
        "v=spf1 ip4:192.0.2.0/24 -include:Mail.Example mx//64 "
        "exists:%{i}.example.test -all include:after.example redirect=backup.example",
    )
    assert result["status"] == "present"
    assert result["fallback"] == "fail"
    assert result["top_level_lookup_terms"] == 3
    assert result["include_specs"] == ["Mail.Example"]
    assert result["redirect"] == "backup.example"
    assert result["mechanisms"][1] == {"name": "include", "qualifier": "-", "before_all": True}
    assert result["mechanisms"][-1]["before_all"] is False
    assert set(result["notes"]) == {"mechanisms_after_all", "redirect_ignored_with_all"}


@pytest.mark.parametrize(
    ("terms", "expected"),
    [
        ("+all", "pass"),
        ("ALL", "pass"),
        ("-all", "fail"),
        ("~all", "softfail"),
        ("?all", "neutral"),
        ("ptr", "neutral"),
        ("redirect=Spf.Example", "redirect"),
    ],
)
def test_spf_fallback_is_not_an_actual_message_evaluation(terms, expected):
    result = observe("spf", f"v=spf1 {terms}")
    assert result["fallback"] == expected
    assert result["status"] == ("weak" if expected == "pass" else "present")


@pytest.mark.parametrize(
    "terms",
    [
        "ip4:2001:db8::1 -all",
        "ip6:2001:db8::1/129 -all",
        "ip4:192.0.2.1/33 -all",
        "ip4:192.0.2.1/255.255.255.0 -all",
        "mx/33 -all",
        "a//129 -all",
        "include: -all",
        "all:invalid",
        "redirect=first.example REDIRECT=second.example",
        "exp=",
        "example -all",
        "-all\t",
    ],
)
def test_spf_identifies_common_format_problems(terms):
    result = observe("spf", f"v=spf1 {terms}")
    assert result["status"] == "malformed"
    assert result["fallback"] is None
    assert result["issues"]


def test_spf_counts_only_potential_terms_in_the_observed_record():
    result = observe("spf", "v=spf1" + " mx" * 9 + " include:a.example redirect=b.example")
    assert result["top_level_lookup_terms"] == 11
    assert result["notes"] == ["more_than_10_lookup_terms_in_record"]
    assert result["status"] == "present"  # An actual message may match earlier.


def test_dmarc_rfc9989_publish_intent_is_not_effective_policy():
    result = observe(
        "dmarc",
        "v=DMARC1; adkim=s; p=reject; aspf=r; sp=quarantine; np=none; t=y; "
        "rua=mailto:reports@example.test; pct=20; unknown=foo;",
    )
    assert result["status"] == "present"
    assert result["policy"] == "reject"
    assert result["subdomain_policy"] == "quarantine"
    assert result["nonexistent_subdomain_policy"] == "none"
    assert (result["dkim_alignment"], result["spf_alignment"]) == ("s", "r")
    assert result["test_mode"] == "y"
    assert result["aggregate_reporting"] and not result["failure_reporting"]
    assert set(result["notes"]) == {
        "legacy_pct_not_interpreted_under_rfc9989",
        "receiver_test_mode_requested",
    }
    assert result["evaluation"] == "exact_name_no_inheritance_or_receiver_simulation"


def test_dmarc_without_p_defaults_to_none_for_syntactically_valid_record():
    result = observe("dmarc", "v=DMARC1; rua=mailto:reports@example.test")
    assert result["status"] == "weak"
    assert result["policy"] == "none"
    assert result["notes"] == ["p_not_published_default_none_under_rfc9989"]


@pytest.mark.parametrize(
    "record",
    [
        "v=dmarc1; p=none",
        "v=DMARC1; p=reject; p=none",
        "v=DMARC1; p=reject; t=maybe",
        "v=DMARC1; p=reject; aspf=strict",
        "v=DMARC1; p=reject; sp=unknown",
        "v=DMARC1; p=reject; fo=d:0:1",
        "v=DMARC1; p=reject; rua=mailto:test@example.test,",
        "v=DMARC1; p=reject;; t=y",
    ],
)
def test_dmarc_identifies_common_format_problems(record):
    result = observe("dmarc", record)
    assert result["status"] == "malformed"
    assert result["issues"]


def test_dmarc_counts_multiple_candidate_records_without_picking_one():
    result = observe("dmarc", "unrelated TXT", "v=DMARC1; p=none", "v=DMARC1; p=reject")
    assert result["status"] == "multiple"
    assert "policy" not in result
