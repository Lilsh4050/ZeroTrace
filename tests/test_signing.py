import copy
import json

from modules import signing
from modules.api import trust_check
from modules.report_generator import to_json, to_markdown


def _rep():
    return trust_check("http://sbi-kyc-update.verify-secure.top/login")


def test_report_is_signed_and_verifies():
    r = _rep()
    assert r["attestation"]["algorithm"] == "Ed25519"
    assert signing.verify_attestation(r["attestation"])["valid"] is True


def test_raw_input_not_in_signed_payload():
    p = _rep()["attestation"]["payload"]
    assert "verify-secure" not in json.dumps(p) and len(p["input_sha256"]) == 64


def test_tampering_is_detected():
    att = copy.deepcopy(_rep()["attestation"])
    att["payload"]["score"] = 1
    assert signing.verify_attestation(att)["valid"] is False
    att2 = copy.deepcopy(_rep()["attestation"])
    att2["payload"]["indicators"] = []
    assert signing.verify_attestation(att2)["valid"] is False


def test_wrong_key_rejected(monkeypatch):
    att = _rep()["attestation"]
    import base64, os
    monkeypatch.setenv("ZT_SIGNING_KEY", base64.b64encode(os.urandom(32)).decode())
    res = signing.verify_attestation(att)
    assert res["valid"] is False


def test_deployment_key_marks_key_class(monkeypatch):
    import base64, os
    monkeypatch.setenv("ZT_SIGNING_KEY", base64.b64encode(os.urandom(32)).decode())
    att = _rep()["attestation"]
    assert att["payload"]["key_class"] == "deployment" and signing.verify_attestation(att)["valid"]


def test_exports_carry_attestation_and_garbage_is_safe():
    r = _rep()
    assert "attestation" in json.loads(to_json(r)) and "## Attestation" in to_markdown(r)
    assert signing.verify_attestation({})["valid"] is False
    assert signing.verify_attestation({"algorithm": "Ed25519", "key_id": "x", "payload": {}, "signature": "!!"})["valid"] is False
