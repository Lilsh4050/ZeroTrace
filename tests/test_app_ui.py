"""Headless UI smoke tests using Streamlit's AppTest (no browser, no network needed: DNS is switched off)."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def _app():
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    assert not at.exception
    return at


def _no_dns(at):
    for t in at.toggle:
        if "DNS" in t.label:
            t.set_value(False)


def _check(at, text):
    at.text_area(key="q_in").set_value(text)
    at.button(key="go").click().run()
    assert not at.exception
    return " ".join(m.value for m in at.markdown)


def test_app_loads_with_scenarios():
    at = _app()
    assert any("Digital arrest" in b.label for b in at.button)
    assert len(at.tabs) == 0


def test_link_high_and_low():
    at = _app(); _no_dns(at)
    assert "HIGH RISK" in _check(at, "http://sbi-kyc-update.verify-secure.top/login")
    assert "LOW-RISK INDICATORS" in _check(at, "https://www.wikipedia.org/")


def test_message_high_and_genuine_otp_low():
    at = _app(); _no_dns(at)
    assert "HIGH RISK" in _check(at, "Dear customer your account will be blocked today. Update KYC now and share OTP")
    assert "LOW-RISK INDICATORS" in _check(at, "Your OTP is 482913 for your transaction of Rs 1,250. Do not share it with anyone. - HDFC Bank")


def test_upi_autodetected():
    at = _app()
    txt = _check(at, "upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999")
    assert "HIGH RISK" in txt and "Detected: UPI" in txt


def test_empty_input_shows_error():
    at = _app()
    at.text_area(key="q_in").set_value("")
    at.button(key="go").click().run()
    assert not at.exception and at.error


def test_scenario_button_fills_input():
    at = _app()
    next(b for b in at.button if "Digital arrest" in b.label).click().run()
    assert "CBI" in at.text_area(key="q_in").value


def test_rate_limit_message():
    at = _app(); _no_dns(at)
    for _ in range(16):
        at.text_area(key="q_in").set_value("https://example.com")
        at.button(key="go").click().run()
    assert at.error and "Rate limit" in at.error[0].value


def test_ai_checkbox_and_graceful_failure_when_key_present(monkeypatch):
    import requests

    def boom(*a, **k):
        raise ConnectionError("blocked")

    monkeypatch.setenv("GEMINI_API_KEY", "dummy-not-a-real-key")
    monkeypatch.setattr(requests, "post", boom)
    at = _app(); _no_dns(at)
    assert any("AI second opinion" in c.label for c in at.checkbox)
    at.checkbox(key="opinion_cb").set_value(True)
    txt = _check(at, "Dear customer your account will be blocked today. Update KYC and share OTP")
    txt += " ".join(c.value for c in at.caption)
    assert "HIGH RISK" in txt and "AI second opinion unavailable" in txt
