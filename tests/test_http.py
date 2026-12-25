from unittest.mock import MagicMock, Mock, call

import pytest

from osmpulse.analyzers import http
from osmpulse.analyzers.scope import ScopeError


def test_redirect_recorded_but_not_followed_by_default(monkeypatch):
    request = Mock(return_value=(307, {"location": "/home"}, "8.8.8.8"))
    monkeypatch.setattr(http, "_request", request)
    result = http.analyze_http("example.com")
    assert result["redirect_chain"][0]["location"] == "/home"
    assert result["status_code"] == 307
    assert result["stop_reason"] == "redirects_disabled"
    assert "security_headers" not in result
    request.assert_called_once()


def test_successful_same_host_redirect_evaluates_only_final_response(monkeypatch):
    request = Mock(
        side_effect=[
            (
                302,
                {"location": "/home", "content-security-policy": "default-src 'self'"},
                "8.8.8.8",
            ),
            (200, {"content-type": "text/html", "referrer-policy": "no-referrer"}, "8.8.8.8"),
        ]
    )
    monkeypatch.setattr(http, "_request", request)
    result = http.analyze_http("example.com", follow_redirects=True)
    assert [hop["status_code"] for hop in result["redirect_chain"]] == [302, 200]
    assert result["final_url"] == "https://example.com/home"
    assert not result["security_headers"]["content-security-policy"]["present"]
    assert 0 < request.call_args_list[1].args[1] <= request.call_args_list[0].args[1] <= 5


@pytest.mark.parametrize(
    "location",
    [
        "https://other.example.org/",
        "https://child.example.com/",
        "https://127.0.0.1/",
        "http://example.com/",
        "https://example.com:8443/",
        "https://user@example.com/",
        "https://example.com:bogus/",
        "///example.com/path",
        "https:/path",
        "//[broken",
        "/bad\r\nheader",
        "/has space",
        r"/unsafe\path",
        "https://example.com//bad",
    ],
)
def test_scope_rejects_invalid_or_outside_locations(location):
    with pytest.raises(ScopeError):
        http.scoped_url("https://example.com/", location, {"example.com"})


def test_external_redirect_requires_exact_host_opt_in(monkeypatch):
    request = Mock(
        side_effect=[
            (301, {"location": "https://www.example.org/"}, "8.8.8.8"),
            (204, {}, "8.8.4.4"),
        ]
    )
    monkeypatch.setattr(http, "_request", request)
    report = http.analyze_http("example.com", follow_redirects=True)
    assert report["stop_reason"] == "host_outside_allowed_scope"
    request.assert_called_once()
    request.reset_mock(side_effect=True)
    request.side_effect = [
        (301, {"location": "https://www.example.org/"}, "8.8.8.8"),
        (204, {}, "8.8.4.4"),
    ]
    report = http.analyze_http(
        "example.com", follow_redirects=True, allowed_hosts=("www.example.org",)
    )
    assert report["final_url"] == "https://www.example.org/"


def test_chain_preserved_if_an_allowed_destination_times_out(monkeypatch):
    request = Mock(side_effect=[(302, {"location": "/home"}, "8.8.8.8"), TimeoutError])
    monkeypatch.setattr(http, "_request", request)
    report = http.analyze_http("example.com", follow_redirects=True)
    assert report["stop_reason"] == "timeout"
    assert len(report["redirect_chain"]) == 1
    assert "security_headers" not in report


def test_limit_and_loop(monkeypatch):
    request = Mock(side_effect=[(302, {"location": f"/p{i}"}, "8.8.8.8") for i in range(4)])
    monkeypatch.setattr(http, "_request", request)
    assert (
        http.analyze_http("example.com", follow_redirects=True)["stop_reason"] == "redirect_limit"
    )
    assert request.call_count == 4
    request.reset_mock(side_effect=True)
    request.return_value = (302, {"location": "/#fragment"}, "8.8.8.8")
    assert http.analyze_http("example.com", follow_redirects=True)["stop_reason"] == "redirect_loop"
    request.assert_called_once()


def test_http_transport_sends_no_credentials_and_does_not_read_body(monkeypatch):
    connection = MagicMock(peer_ip="8.8.8.8")
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 302
    response.getheaders.return_value = [("Location", "/new"), ("Set-Cookie", "session=mock")]
    response.headers.get_all.return_value = ["/new"]
    mock = Mock(return_value=connection)
    monkeypatch.setattr(http, "_PinnedHTTPSConnection", mock)
    assert http._request("https://example.com/path?a=b", 3)[0] == 302
    assert mock.call_args == call("example.com", 3)
    method, target = connection.request.call_args.args
    assert (method, target) == ("GET", "/path?a=b")
    assert set(connection.request.call_args.kwargs["headers"]) == {"User-Agent"}
    response.read.assert_not_called()
    connection.close.assert_called_once()


def test_query_and_fragment_are_omitted_from_reports(monkeypatch):
    request = Mock(
        side_effect=[
            (302, {"location": "/home?item=123#section"}, "8.8.8.8"),
            (200, {}, "8.8.8.8"),
        ]
    )
    monkeypatch.setattr(http, "_request", request)
    report = http.analyze_http("example.com", follow_redirects=True)
    assert report["redirect_chain"][0]["location"] == "/home?[redacted]"
    assert report["final_url"] == "https://example.com/home?[redacted]"
    assert request.call_args.args[0] == "https://example.com/home?item=123"


def test_query_bearing_redirect_does_not_cross_host_even_if_allowlisted():
    with pytest.raises(ScopeError, match="cross_host_query_not_allowed"):
        http.scoped_url(
            "https://example.com/",
            "https://example.org/path?item=123",
            {"example.com", "example.org"},
        )
