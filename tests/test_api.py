import json
from modules.api import trust_check


def test_api_autodetect_and_json_serialisable():
    for text, kind, level in [
        ("http://sbi-kyc-update.verify-secure.top/login", "url", "High"),
        ("upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999", "upi", "High"),
        ("Your OTP is 482913. Do not share it with anyone. - HDFC Bank", "message", "Low"),
    ]:
        r = trust_check(text)
        assert r["ok"] and r["detected_kind"] == kind and r["risk"]["level"] == level and r["api_version"] == "1.0"
        json.dumps(r)


def test_api_errors_are_structured():
    assert trust_check("x", kind="bogus")["ok"] is False
    assert trust_check("")["ok"] is False
