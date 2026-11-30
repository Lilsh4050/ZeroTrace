"""Signed trust reports: tamper-evident attestations (Ed25519).

A report's *decision-relevant core* (input hash, score, level, indicator ids/weights/evidence classes,
engine + feed versions, timestamp) is serialised canonically and signed. Anyone holding the public key can
check that a report shown to a bank, a family member or the cybercrime portal was issued by this ZeroTrace
deployment and was not edited afterwards. The raw input is NOT in the signed payload, only its SHA-256.

Key handling: set ZT_SIGNING_KEY (base64 of a 32-byte seed) in the deployment secrets. Without it a public
DEMO key is used and the attestation says so - fine for demos, worthless as proof of origin.
What a signature does NOT prove: that the verdict is correct, only who issued it and that it is unchanged.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ALGORITHM = "Ed25519"
SCHEMA = "zerotrace.attestation/1"
_DEMO_SEED = hashlib.sha256(b"zerotrace-public-demo-key-not-secret").digest()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _load_private() -> tuple[Ed25519PrivateKey, str]:
    raw = os.environ.get("ZT_SIGNING_KEY", "").strip()
    if raw:
        try:
            seed = base64.b64decode(raw)
            if len(seed) == 32:
                return Ed25519PrivateKey.from_private_bytes(seed), "deployment"
        except Exception:
            pass
    return Ed25519PrivateKey.from_private_bytes(_DEMO_SEED), "demo"


def public_key_b64(priv: Ed25519PrivateKey | None = None) -> str:
    priv = priv or _load_private()[0]
    return _b64(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def key_id(pub_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:16]


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_payload(analysis: dict, feed_date: str = "unknown", engine_version: str = "1.0") -> dict:
    r = analysis["risk"]
    return {
        "schema": SCHEMA,
        "issued_at": analysis.get("generated_at", ""),
        "kind": analysis.get("kind"),
        "input_sha256": hashlib.sha256((analysis.get("input") or "").encode("utf-8")).hexdigest(),
        "score": r["score"],
        "level": r["level"],
        "indicators": sorted(
            [{"id": i["id"], "evidence": i.get("evidence"), "weight": i["weight"]} for i in analysis.get("indicators", [])],
            key=lambda x: (x["id"], x["weight"])),
        "engine_version": engine_version,
        "feed_snapshot": feed_date,
    }


def sign_report(analysis: dict, feed_date: str = "unknown") -> dict:
    priv, klass = _load_private()
    payload = build_payload(analysis, feed_date)
    payload["key_class"] = klass
    pub = public_key_b64(priv)
    return {"payload": payload, "algorithm": ALGORITHM, "key_id": key_id(pub),
            "signature": _b64(priv.sign(_canon(payload)))}


def verify_attestation(envelope: dict, public_key: str | None = None) -> dict:
    """Check an envelope against a trusted public key (default: this deployment's key)."""
    try:
        pub_b64 = public_key or public_key_b64()
        if envelope.get("algorithm") != ALGORITHM:
            return {"valid": False, "reason": "unsupported algorithm"}
        if envelope.get("key_id") != key_id(pub_b64):
            return {"valid": False, "reason": "issued by a different key than the one you trust"}
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(
            base64.b64decode(envelope["signature"]), _canon(envelope["payload"]))
        p = envelope["payload"]
        return {"valid": True, "reason": "signature matches; report unchanged since issue",
                "key_class": p.get("key_class"), "issued_at": p.get("issued_at"), "level": p.get("level"), "score": p.get("score")}
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return {"valid": False, "reason": "signature does not match: the report was altered or is not from this issuer"}


def attach(analysis: dict) -> dict:
    """Return the analysis with a signed attestation attached (never raises; unsigned on error)."""
    if not isinstance(analysis, dict) or not analysis.get("risk"):
        return analysis
    try:
        from modules import blocklist
        out = dict(analysis)
        out["attestation"] = sign_report(analysis, blocklist.snapshot_info()["snapshot_date"])
        return out
    except Exception:
        return analysis
