import pytest

from utils.helpers import RateLimiter, highlight_html
from utils.validators import (ValidationError, inet_aton_like, is_public_ip, parse_ip_host,
                              validate_message, validate_url)


def test_valid_url_normalised():
    p = validate_url("Example.com/path?q=1")
    assert p.scheme == "https" and p.scheme_assumed and p.host == "example.com"


@pytest.mark.parametrize("bad", ["", "   ", None, "javascript:alert(1)", "data:text/html,<b>x</b>",
                                 "file:///etc/passwd", "ftp://example.com", "http://", "http://nodot",
                                 "http://exa mple.com", "http://a.com/\x00"])
def test_invalid_urls_rejected(bad):
    with pytest.raises(ValidationError):
        validate_url(bad)


def test_too_long_url_rejected():
    with pytest.raises(ValidationError):
        validate_url("https://a.com/" + "x" * 3000)


def test_userinfo_detected():
    assert validate_url("http://google.com@evil.example/").has_userinfo


def test_port_parsed_and_bad_port_rejected():
    assert validate_url("http://example.com:8080/").port == 8080
    with pytest.raises(ValidationError):
        validate_url("http://example.com:99999/")


@pytest.mark.parametrize("host,expected", [("3232235777", "192.168.1.1"), ("0xC0A80101", "192.168.1.1"),
                                           ("0300.0250.0.1", "192.168.0.1"), ("127.1", "127.0.0.1")])
def test_obfuscated_ipv4(host, expected):
    assert str(inet_aton_like(host)) == expected


def test_public_vs_private_ip():
    ip = lambda s: parse_ip_host(s)[0]
    assert is_public_ip(ip("8.8.8.8"))
    for priv in ["10.0.0.1", "127.0.0.1", "192.168.1.1", "169.254.169.254", "172.16.0.1", "100.64.0.1", "::1", "0.0.0.0"]:
        assert not is_public_ip(ip(priv)), priv


def test_message_validation():
    assert validate_message("  hello there  ") == "hello there"
    for bad in ["", "   ", None, "x" * 6000, "ab"]:
        with pytest.raises(ValidationError):
            validate_message(bad)


def test_highlight_escapes_html():
    out = highlight_html("<script>alert(1)</script> click here", [{"start": 26, "end": 36, "label": "x\"y"}])
    assert "<script>" not in out and "&lt;script&gt;" in out and "<mark" in out


def test_rate_limiter():
    rl = RateLimiter(max_calls=2, window_seconds=10)
    assert rl.allow(0) and rl.allow(1) and not rl.allow(2)
    assert rl.allow(11)
