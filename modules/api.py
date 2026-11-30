"""Programmatic Trust-Check API: one function, JSON-serialisable result, no UI required.

    from modules.api import trust_check
    result = trust_check("http://sbi-kyc-update.verify-secure.top/login")   # kind auto-detected
    result["risk"]["level"]  ->  "High"

Banks, messaging apps or browser extensions can embed this directly or wrap it in any web framework.
Never fetches the submitted URL. External services (DNS, VirusTotal, Gemini) are opt-in via arguments.
"""
from __future__ import annotations

from modules.detect import detect_kind
from modules.signing import attach as _attach
from modules.pipeline import run_message_check, run_upi_check, run_url_check

API_VERSION = "1.0"


def trust_check(text: str, kind: str | None = None, *, resolve_dns: bool = False, vt_key: str | None = None,
                gemini_key: str | None = None, ai_opinion: bool = False,
                sb_key: str | None = None, rdap: bool = False) -> dict:
    """Analyse a link, message or UPI input. Returns the full evidence report plus api metadata."""
    kind = kind or detect_kind(text)
    if kind not in ("url", "message", "upi"):
        return {"ok": False, "error": f"Unknown kind '{kind}'", "api_version": API_VERSION}
    if kind == "url":
        res = run_url_check(text, resolve_dns=resolve_dns, vt_key=vt_key, ai_key=gemini_key, sb_key=sb_key, rdap=rdap)
    elif kind == "upi":
        res = run_upi_check(text, ai_key=gemini_key)
    else:
        res = run_message_check(text, resolve_dns=resolve_dns, vt_key=vt_key, ai_key=gemini_key,
                                opinion_key=gemini_key if ai_opinion else None, sb_key=sb_key, rdap=rdap)
    res = dict(res)
    res["api_version"] = API_VERSION
    res["detected_kind"] = kind
    return _attach(res)
