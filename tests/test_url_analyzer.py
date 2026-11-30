from modules.url_analyzer import analyze_url, levenshtein, registered_domain

OK_DNS = lambda h: {"status": "ok", "ips": ["93.184.216.34"]}


def ids(url, resolver=OK_DNS):
    r = analyze_url(url, resolver=resolver)
    assert r["ok"], r
    return {i["id"] for i in r["indicators"]}


def test_clean_known_site_has_no_indicators():
    assert ids("https://www.wikipedia.org/") == set()
    assert ids("https://github.com/anthropics") == set()


def test_official_brand_domain_not_flagged():
    assert "brand_impersonation" not in ids("https://www.sbi.co.in/web/personal-banking")
    assert "brand_impersonation" not in ids("https://paypal.com/signin")


def test_brand_impersonation():
    assert "brand_impersonation" in ids("http://sbi-kyc-update.verify-secure.top/login")


def test_typosquat_leet_and_edit_distance():
    assert "typosquat" in ids("https://paypa1.com")
    assert "typosquat" in ids("https://amazonn.com") or "typosquat" in ids("https://amazom.com")


def test_homograph_cyrillic():
    r = ids("https://pаypal.com/login")  # Cyrillic 'a'
    assert "idn_punycode" in r and "typosquat" in r


def test_userinfo_trick():
    assert "userinfo_at" in ids("http://google.com@evil.example/")


def test_ip_hosts():
    assert "ip_host" in ids("http://8.8.8.8/login")
    r = ids("http://3232235777/")
    assert "ip_obfuscated" in r and "internal_ip" in r
    assert "internal_ip" in ids("http://127.0.0.1:8080/")


def test_dns_resolving_to_private_address_flagged():
    r = ids("https://innocent-looking.example", resolver=lambda h: {"status": "ok", "ips": ["169.254.169.254"]})
    assert "dns_internal" in r


def test_dns_failures_are_inconclusive_not_malicious():
    r = analyze_url("https://nonexistent-domain-xyz.example", resolver=lambda h: {"status": "nxdomain", "ips": []})
    ind = [i for i in r["indicators"] if i["id"] == "dns_nxdomain"][0]
    assert ind["evidence"] == "inconclusive"
    r2 = analyze_url("https://example.com", resolver=lambda h: {"status": "timeout", "ips": []})
    assert [i for i in r2["indicators"] if i["id"] == "dns_unavailable"][0]["weight"] == 0


def test_shortener_is_inconclusive():
    r = analyze_url("https://bit.ly/abc", resolver=OK_DNS)
    assert [i for i in r["indicators"] if i["id"] == "shortener"][0]["evidence"] == "inconclusive"


def test_risky_download_and_redirect_param():
    assert "risky_download" in ids("https://example.com/files/kyc_update.apk")
    assert "redirect_param" in ids("https://example.com/out?url=https://evil.example")


def test_suspicious_tld_and_hyphens_and_subdomains():
    r = ids("http://a.b.c.d.my-secure-bank-login-portal.top/")
    assert {"suspicious_tld", "many_subdomains", "many_hyphens", "no_https"} <= r


def test_gov_in_zone_not_flagged_for_brand():
    assert "brand_impersonation" not in ids("https://uidai.gov.in/")


def test_invalid_input_returns_error_not_exception():
    for bad in ["", "javascript:alert(1)", "http://", "ftp://x.com"]:
        r = analyze_url(bad)
        assert r["ok"] is False and r["error"]


def test_dns_can_be_skipped():
    r = analyze_url("https://example.com", resolve_dns=False)
    assert r["dns"]["status"] == "skipped"


def test_registered_domain_and_levenshtein():
    assert registered_domain("a.b.example.co.in") == ("example.co.in", "co.in")
    assert registered_domain("www.example.com") == ("example.com", "com")
    assert levenshtein("kitten", "sitting") == 3


def test_real_resolver_localhost_and_timeout_path():
    from modules.url_analyzer import resolve_host
    r = resolve_host("localhost", timeout=3)
    assert r["status"] == "ok" and any(ip in ("127.0.0.1", "::1") for ip in r["ips"])
    bad = resolve_host("this-domain-should-not-exist-zerotrace.invalid", timeout=3)
    assert bad["status"] in ("nxdomain", "error", "timeout")
