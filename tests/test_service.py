import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from service.api_server import app  # noqa: E402

c = TestClient(app)


def test_health_and_feed():
    assert c.get("/v1/health").json()["status"] == "ok"
    assert c.get("/v1/feed-info").json()["entries"] > 100000


def test_check_scam_message_is_high():
    r = c.post("/v1/check", json={"text": "This is CBI. Digital arrest warrant issued. Join video call now and pay Rs 50000 to clear the case."})
    assert r.status_code == 200
    body = r.json()
    assert body["detected_kind"] == "message" and body["risk"]["level"] == "High" and body["api_version"] == "1.0"


def test_check_upi_autodetect():
    r = c.post("/v1/check", json={"text": "upi://pay?pa=refund.helpdesk@okaxis&pn=SBI%20Refund&am=4999"})
    assert r.json()["detected_kind"] == "upi"


def test_validation_errors():
    assert c.post("/v1/check", json={"text": ""}).status_code == 422
    assert c.post("/v1/check", json={"text": "x", "kind": "nope"}).status_code == 422


def test_verify_roundtrip_and_tamper():
    rep = c.post("/v1/check", json={"text": "http://sbi-kyc-update.verify-secure.top/login"}).json()
    assert c.post("/v1/verify", json={"attestation": rep["attestation"]}).json()["valid"] is True
    rep["attestation"]["payload"]["score"] = 0
    assert c.post("/v1/verify", json={"attestation": rep["attestation"]}).json()["valid"] is False
    assert c.get("/v1/public-key").json()["algorithm"] == "Ed25519"
