import json

from modules.pipeline import run_message_check, run_url_check
from modules.risk_engine import assess, combine, level_for, recommendations
from modules.report_generator import to_json, to_markdown

OK_DNS = lambda h: {"status": "ok", "ips": ["93.184.216.34"]}


def test_combine_is_bounded_and_monotonic():
    assert combine([]) == 0
    assert combine([30]) == 30
    assert combine([30, 30]) > 30
    assert combine([95] * 20) <= 100


def test_levels():
    assert level_for(0) == "Low" and level_for(24) == "Low"
    assert level_for(25) == "Medium" and level_for(54) == "Medium"
    assert level_for(55) == "High"


def test_low_never_says_safe():
    r = assess([])
    assert r["level"] == "Low" and "NOT a guarantee" in r["headline"]


def test_threat_intel_floors_score():
    assert assess([], "malicious")["score"] >= 90
    assert assess([], "suspicious")["score"] >= 60
    assert assess([], "no_detections")["score"] == 0


def test_recommendations_are_specific():
    recs = recommendations("High", [{"id": "digital_arrest"}, {"id": "credential_request"}])
    joined = " ".join(recs)
    assert "1930" in joined and "OTP" in joined


def test_end_to_end_url_scores():
    bad = run_url_check("http://sbi-kyc-update.verify-secure.top/login", resolver=OK_DNS)
    good = run_url_check("https://www.wikipedia.org/", resolver=OK_DNS)
    assert bad["risk"]["level"] == "High"
    assert good["risk"]["level"] == "Low"


def test_end_to_end_message_scores():
    scam = run_message_check("Dear customer, SBI account will be blocked today. Update KYC now http://sbi-kyc.top/x and share OTP", resolver=OK_DNS)
    ok = run_message_check("Your OTP is 482913. Do not share it with anyone. - HDFC Bank", resolver=OK_DNS)
    assert scam["risk"]["level"] == "High" and ok["risk"]["level"] == "Low"


def test_virustotal_flow_with_mock():
    mal = lambda url, key: {"status": "malicious", "malicious": 12, "suspicious": 1, "total_engines": 90, "permalink": "x"}
    r = run_url_check("https://example.com", resolver=OK_DNS, vt_key="k", vt_func=mal)
    assert r["risk"]["score"] >= 90
    assert any(i["evidence"] == "confirmed" for i in r["indicators"])
    none = lambda url, key: {"status": "no_detections", "malicious": 0, "suspicious": 0, "total_engines": 90}
    r2 = run_url_check("https://example.com", resolver=OK_DNS, vt_key="k", vt_func=none)
    assert r2["risk"]["level"] == "Low"
    ti = [i for i in r2["indicators"] if i["id"] == "ti_none"][0]
    assert ti["evidence"] == "inconclusive" and "NOT mean the URL is safe" in ti["detail"]


def test_internal_urls_never_sent_to_third_party():
    called = []
    r = run_url_check("http://127.0.0.1/admin", resolver=OK_DNS, vt_key="k", vt_func=lambda u, k: called.append(u) or {"status": "not_found"})
    assert called == [] and r["risk"]["level"] in ("Medium", "High")


def test_reports_export():
    r = run_url_check("http://sbi-kyc-update.verify-secure.top/login", resolver=OK_DNS)
    md = to_markdown(r)
    assert "ZeroTrace Security Report" in md and "Heuristic indicator" in md and "cannot tell you" in md
    assert json.loads(to_json(r))["risk"]["level"] == "High"
