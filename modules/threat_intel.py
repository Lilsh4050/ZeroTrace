"""Optional VirusTotal lookup (read-only: looks up an EXISTING report, never submits or scans the URL).

Only used when the user turns it on AND an API key is configured. All failures degrade
gracefully to 'unavailable' so the rest of the analysis still works.
"""
from __future__ import annotations

import base64

import requests

from utils.helpers import make_indicator

VT_URL = "https://www.virustotal.com/api/v3/urls/{id}"


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def lookup_virustotal(url: str, api_key: str | None, http_get=None, timeout: float = 8.0) -> dict:
    if not api_key:
        return {"status": "not_configured"}
    get = http_get or requests.get
    uid = url_id(url)
    try:
        resp = get(VT_URL.format(id=uid), headers={"x-apikey": api_key}, timeout=timeout)
    except Exception:
        return {"status": "unavailable", "reason": "network error or timeout"}
    code = getattr(resp, "status_code", 0)
    if code == 404:
        return {"status": "not_found", "permalink": f"https://www.virustotal.com/gui/url/{uid}"}
    if code in (401, 403):
        return {"status": "unavailable", "reason": "API key rejected"}
    if code == 429:
        return {"status": "unavailable", "reason": "rate limit reached"}
    if code != 200:
        return {"status": "unavailable", "reason": f"HTTP {code}"}
    try:
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
    except Exception:
        return {"status": "unavailable", "reason": "unexpected response format"}
    status = "malicious" if mal >= 3 else "suspicious" if (mal >= 1 or sus >= 1) else "no_detections"
    return {
        "status": status,
        "malicious": mal,
        "suspicious": sus,
        "total_engines": total,
        "permalink": f"https://www.virustotal.com/gui/url/{uid}",
    }


def indicator_from_result(ti: dict):
    """Translate a lookup result into an indicator (or None when nothing was checked)."""
    s = ti.get("status")
    if s == "malicious":
        return make_indicator(
            "ti_malicious", "threat_intel", "Flagged malicious by security engines",
            f"{ti['malicious']} of {ti['total_engines']} engines on VirusTotal report this URL as malicious.",
            90, evidence="confirmed")
    if s == "suspicious":
        return make_indicator(
            "ti_suspicious", "threat_intel", "Flagged by a security engine",
            f"VirusTotal: {ti['malicious']} malicious / {ti['suspicious']} suspicious out of {ti['total_engines']} engines. "
            "Low counts can be false positives.", 40, evidence="confirmed")
    if s == "no_detections":
        return make_indicator(
            "ti_none", "threat_intel", "No engine on VirusTotal flags this URL",
            "This only means no known report exists. New phishing pages are often not yet listed. It does NOT mean the URL is safe.",
            0, evidence="inconclusive")
    if s == "not_found":
        return make_indicator(
            "ti_unknown", "threat_intel", "URL not present in VirusTotal's database",
            "No threat-intelligence verdict is available either way.", 0, evidence="inconclusive")
    if s == "unavailable":
        return make_indicator(
            "ti_unavailable", "threat_intel", "Threat-intelligence lookup unavailable",
            f"Reason: {ti.get('reason', 'unknown')}. Result is unaffected by this source.", 0, evidence="inconclusive")
    return None
