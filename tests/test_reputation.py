from datetime import datetime, timezone

from modules.pipeline import run_message_check, run_url_check
from modules.reputation import indicators_for, lookup_domain_age, lookup_safe_browsing

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


class R:
    def __init__(self, code=200, data=None):
        self.status_code, self._d = code, data or {}

    def json(self):
        if self._d is None:
            raise ValueError
        return self._d


def rdap(date):
    return lambda *a, **k: R(200, {"events": [{"eventAction": "registration", "eventDate": date}]})


def test_age_parsing_and_buckets():
    a = lookup_domain_age("x.com", rdap("2026-11-27T10:00:00Z"), now=NOW)
    assert a["status"] == "ok" and a["age_days"] == 2
    assert indicators_for(a, None)[0]["id"] == "domain_very_new"
    assert indicators_for(lookup_domain_age("x.com", rdap("2026-11-10T00:00:00Z"), now=NOW), None)[0]["id"] == "domain_new"
    old = indicators_for(lookup_domain_age("x.com", rdap("2015-01-01T00:00:00Z"), now=NOW), None)[0]
    assert old["weight"] == 0 and old["evidence"] == "inconclusive"


def test_age_failures_are_soft():
    assert lookup_domain_age("x.com", lambda *a, **k: R(404))["status"] == "not_found"
    assert lookup_domain_age("x.com", lambda *a, **k: R(500))["status"] == "unavailable"
    def boom(*a, **k): raise TimeoutError
    assert lookup_domain_age("x.com", boom)["status"] == "unavailable"
    assert lookup_domain_age("x.com", lambda *a, **k: R(200, {"events": []}))["status"] == "unavailable"
    assert indicators_for({"status": "unavailable", "reason": "r"}, None)[0]["weight"] == 0


def test_safe_browsing_paths():
    assert lookup_safe_browsing("http://a", None)["status"] == "not_configured"
    hit = lookup_safe_browsing("http://a", "k", lambda *a, **k: R(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}))
    assert hit["status"] == "malicious"
    ind = indicators_for(None, hit)[0]
    assert ind["evidence"] == "confirmed" and ind["weight"] >= 80
    assert lookup_safe_browsing("http://a", "k", lambda *a, **k: R(200, {}))["status"] == "no_match"
    assert lookup_safe_browsing("http://a", "k", lambda *a, **k: R(403))["status"] == "unavailable"
    assert lookup_safe_browsing("http://a", "k", lambda *a, **k: R(429))["reason"] == "quota reached"


def test_pipeline_integration_and_high_for_new_plus_listed():
    r = run_url_check("http://sbi-kyc-update.verify-secure.top/login", resolve_dns=False, rdap=True, sb_key="k",
                      age_func=lambda d: {"status": "ok", "registered": "2026-11-28", "age_days": 2},
                      sb_func=lambda u, k: {"status": "malicious", "threats": ["SOCIAL_ENGINEERING"]})
    ids = {i["id"] for i in r["indicators"]}
    assert {"domain_very_new", "sb_malicious"} <= ids and r["risk"]["level"] == "High"
    assert "Google Safe Browsing" in r["checks_run"]


def test_internal_addresses_never_sent_to_third_parties():
    called = []
    run_url_check("http://192.168.1.5/login", resolve_dns=False, rdap=True, sb_key="k",
                  age_func=lambda d: called.append(d), sb_func=lambda u, k: called.append(u))
    assert called == []


def test_message_with_link_uses_lookups_and_off_by_default():
    msg = "Your KYC is pending, update now http://sbi-kyc-update.verify-secure.top/login"
    r = run_message_check(msg, resolve_dns=False, rdap=True, age_func=lambda d: {"status": "ok", "registered": "2026-11-28", "age_days": 2})
    assert any(i["id"] == "domain_very_new" for i in r["indicators"])
    r2 = run_message_check(msg, resolve_dns=False)
    assert not any(i["id"].startswith("domain_") for i in r2["indicators"])
