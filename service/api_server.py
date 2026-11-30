"""HTTP service around the Trust-Check API.   uvicorn service.api_server:app --port 8000

POST /v1/check  {"text": "...", "kind": null|"url"|"message"|"upi", "resolve_dns": false}
GET  /v1/health ; GET /v1/feed-info ; docs at /docs (OpenAPI)
The submitted URL is never fetched. No input is stored or logged. Third-party services (VirusTotal,
Gemini) are not reachable through this service unless the operator sets VT_API_KEY / GEMINI_API_KEY.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from modules import blocklist
from modules.api import API_VERSION, trust_check
from modules import signing

app = FastAPI(title="ZeroTrace Trust-Check API", version=API_VERSION,
              description="Explainable scam / phishing risk for links, messages and UPI IDs. Evidence-labelled, never says 'safe'.")


class CheckRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="A URL, an SMS/WhatsApp text, or a UPI ID / upi:// link")
    kind: str | None = Field(None, pattern="^(url|message|upi)$", description="Optional; auto-detected when omitted")
    resolve_dns: bool = Field(False, description="Optional DNS lookup (the link itself is never opened)")
    rdap: bool = Field(False, description="Optional registry lookup of the domain's registration date (sends the domain to rdap.org)")


@app.get("/v1/health")
def health():
    return {"status": "ok", "api_version": API_VERSION}


@app.get("/v1/feed-info")
def feed_info():
    return blocklist.snapshot_info()


@app.post("/v1/check")
def check(req: CheckRequest):
    res = trust_check(req.text, req.kind, resolve_dns=req.resolve_dns,
                      vt_key=os.environ.get("VT_API_KEY"), gemini_key=None,
                      sb_key=os.environ.get("SB_API_KEY"), rdap=req.rdap)
    if res.get("ok") is False:
        raise HTTPException(status_code=422, detail=res.get("error", "Invalid input"))
    return res


class VerifyRequest(BaseModel):
    attestation: dict


@app.get("/v1/public-key")
def public_key():
    return {"algorithm": signing.ALGORITHM, "public_key": signing.public_key_b64(),
            "key_id": signing.key_id(signing.public_key_b64()), "key_class": signing._load_private()[1]}


@app.post("/v1/verify")
def verify(req: VerifyRequest):
    """Verify a report's `attestation` object against this service's public key."""
    return signing.verify_attestation(req.attestation)
