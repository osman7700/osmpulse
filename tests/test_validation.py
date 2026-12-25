import pytest

from osmpulse.core.validation import normalize_domain


def test_normalizes_domain():
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com",
        "bad",
        "127.0.0.1",
        "a/b",
        "user@example.com",
        "example.com..",
        "exam\nple.com",
        "example.com:443",
        "bad_label.example",
        "xn--.example",
        "example.123",
    ],
)
def test_rejects_invalid_target(value):
    with pytest.raises(ValueError):
        normalize_domain(value)
