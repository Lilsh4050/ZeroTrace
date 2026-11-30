from modules import blocklist
from modules.url_analyzer import analyze_url

ENT = frozenset({"evil-bank.xyz", "weebly.com"})


def test_exact_and_subdomain_match():
    assert blocklist.match("evil-bank.xyz", ENT) == "evil-bank.xyz"
    assert blocklist.match("login.evil-bank.xyz", ENT) == "evil-bank.xyz"


def test_no_match_and_no_tld_match():
    assert blocklist.match("good.com", ENT) is None
    assert blocklist.match("xyz", frozenset({"xyz"})) is None


def test_shared_platform_not_blocked_wholesale():
    assert blocklist.match("anyone.weebly.com", ENT) is None


def test_snapshot_loaded_and_popular_sites_clean():
    assert blocklist.snapshot_info()["entries"] > 100000
    for h in ("google.com", "pastebin.com", "gravatar.com", "sbi.co.in"):
        assert blocklist.match(h) is None


def test_listed_domain_is_confirmed_high_risk(monkeypatch):
    monkeypatch.setattr(blocklist, "_load", lambda: ENT)
    r = analyze_url("http://secure.evil-bank.xyz/login", resolve_dns=False)
    ids = {i["id"]: i for i in r["indicators"]}
    assert ids["known_phishing_feed"]["evidence"] == "confirmed"
