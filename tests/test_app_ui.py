"""Headless UI smoke tests using Streamlit's AppTest (no browser, no network needed: DNS is switched off)."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def _app():
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    assert not at.exception
    return at


def test_app_loads():
    at = _app()
    assert len(at.tabs) == 4


def _no_dns(at):
    for t in at.toggle:
        if "DNS" in t.label:
            t.set_value(False)


def test_url_flow_high_and_low():
    at = _app()
    _no_dns(at)
    at.text_input(key="url_in").set_value("http://sbi-kyc-update.verify-secure.top/login")
    at.button(key="go_url").click().run()
    assert not at.exception
    assert "HIGH RISK" in " ".join(m.value for m in at.markdown)
    at.text_input(key="url_in").set_value("https://www.wikipedia.org/")
    at.button(key="go_url").click().run()
    assert "LOW-RISK INDICATORS" in " ".join(m.value for m in at.markdown)


def test_invalid_url_shows_error():
    at = _app()
    at.text_input(key="url_in").set_value("javascript:alert(1)")
    at.button(key="go_url").click().run()
    assert not at.exception and at.error and "Unsupported scheme" in at.error[0].value


def test_message_flow_and_empty_input():
    at = _app()
    _no_dns(at)
    at.text_area(key="msg_in").set_value("Dear customer your account will be blocked today. Update KYC now and share OTP")
    at.button(key="go_msg").click().run()
    assert not at.exception and "HIGH RISK" in " ".join(m.value for m in at.markdown)
    at.text_area(key="msg_in").set_value("")
    at.button(key="go_msg").click().run()
    assert at.error


def test_rate_limit_message():
    at = _app()
    _no_dns(at)
    for _ in range(16):
        at.text_input(key="url_in").set_value("https://example.com")
        at.button(key="go_url").click().run()
    assert at.error and "Rate limit" in at.error[0].value


def test_upi_tab_flow():
    at = _app()
    at.text_input(key="upi_in").set_value("upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999")
    at.button(key="go_upi").click().run()
    assert not at.exception and "HIGH RISK" in " ".join(m.value for m in at.markdown)
    at.text_input(key="upi_in").set_value("not valid")
    at.button(key="go_upi").click().run()
    assert at.error


def test_ai_checkbox_and_graceful_failure_when_key_present(monkeypatch):
    import requests

    def boom(*a, **k):
        raise ConnectionError("blocked")

    monkeypatch.setenv("GEMINI_API_KEY", "dummy-not-a-real-key")
    monkeypatch.setattr(requests, "post", boom)
    at = _app()
    _no_dns(at)
    assert any("AI second opinion" in c.label for c in at.checkbox)
    at.checkbox(key="opinion_cb").set_value(True)
    at.text_area(key="msg_in").set_value("Dear customer your account will be blocked today. Update KYC and share OTP")
    at.button(key="go_msg").click().run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown) + " ".join(c.value for c in at.caption)
    assert "HIGH RISK" in text and "AI second opinion unavailable" in text
