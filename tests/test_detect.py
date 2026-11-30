import pytest
from modules.detect import detect_kind


@pytest.mark.parametrize("text,kind", [
    ("https://www.wikipedia.org/", "url"),
    ("http://203.0.113.7/kyc/update.apk", "url"),
    ("sbi-kyc-update.verify-secure.top/login", "url"),
    ("javascript:alert(1)", "message"),
    ("rahul.sharma@oksbi", "upi"),
    ("upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999", "upi"),
    ("Dear customer your account will be blocked, update KYC", "message"),
    ("", "message"),
    ("   ", "message"),
])
def test_detect_kind(text, kind):
    assert detect_kind(text) == kind
