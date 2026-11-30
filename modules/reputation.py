"""Optional, opt-in reputation lookups that go beyond the URL's shape. Read-only; the link itself is never opened.

* RDAP domain age: asks the domain registry (via rdap.org) when the domain was registered. Only the domain name is sent.
* Google Safe Browsing v4 (needs SB_API_KEY; free for non-commercial use): looks the URL up in Google's threat lists.
Both fail soft: an outage never changes the score and is shown as 'inconclusive'.
"""
from __future__ import annotations

from datetime import datetime, timezone

import requests

from utils.helpers import make_indicator

RDAP_URL = "https://rdap.org/domain/{d}"
SB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def _parse_dt(s: str):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


_AGE_CACHE: dict = {}
_AGE_TTL = 6 * 3600


def lookup_domain_age(domain: str, http_get=None, now=None, timeout: float = 4.0) -> dict:
    """RDAP registration date. Successful results are cached in-process for 6 h (a registration date does not change)."""
    import time
    if http_get is None:
        hit = _AGE_CACHE.get(domain)
        if hit and time.time() - hit[0] < _AGE_TTL:
            return dict(hit[1])
        res = _lookup_domain_age(domain, None, now, timeout)
        if res["status"] in ("ok", "not_found"):
            _AGE_CACHE[domain] = (time.time(), res)
        return res
    return _lookup_domain_age(domain, http_get, now, timeout)


def _lookup_domain_age(domain: str, http_get, now, timeout: float) -> dict:
    get = http_get or requests.get
    try:
        resp = get(RDAP_URL.format(d=domain), timeout=timeout, headers={"Accept": "application/rdap+json"})
    except Exception:
        return {"status": "unavailable", "reason": "network error or timeout"}
    code = getattr(resp, "status_code", 0)
    if code == 404:
        return {"status": "not_found"}
    if code != 200:
        return {"status": "unavailable", "reason": f"HTTP {code}"}
    try:
        events = resp.json().get("events", [])
        reg = next(_parse_dt(e["eventDate"]) for e in events if e.get("eventAction") == "registration")
        if reg is None:
            raise ValueError
        now = now or datetime.now(timezone.utc)
        if reg.tzinfo is None:
            reg = reg.replace(tzinfo=timezone.utc)
        return {"status": "ok", "registered": reg.date().isoformat(), "age_days": max(0, (now - reg).days)}
    except Exception:
        return {"status": "unavailable", "reason": "registration date not in registry response"}


def lookup_safe_browsing(url: str, api_key: str | None, http_post=None, timeout: float = 6.0) -> dict:
    if not api_key:
        return {"status": "not_configured"}
    post = http_post or requests.post
    body = {"client": {"clientId": "zerotrace", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        resp = post(SB_URL, params={"key": api_key}, json=body, timeout=timeout)
    except Exception:
        return {"status": "unavailable", "reason": "network error or timeout"}
    code = getattr(resp, "status_code", 0)
    if code in (400, 401, 403):
        return {"status": "unavailable", "reason": "API key rejected or API not enabled"}
    if code == 429:
        return {"status": "unavailable", "reason": "quota reached"}
    if code != 200:
        return {"status": "unavailable", "reason": f"HTTP {code}"}
    try:
        matches = resp.json().get("matches", [])
    except Exception:
        return {"status": "unavailable", "reason": "unexpected response format"}
    if matches:
        return {"status": "malicious", "threats": sorted({m.get("threatType", "UNKNOWN") for m in matches})}
    return {"status": "no_match"}


def indicators_for(age: dict | None, sb: dict | None) -> list[dict]:
    out = []
    if age:
        if age["status"] == "ok":
            d = age["age_days"]
            if d < 7:
                out.append(make_indicator("domain_very_new", "threat_intel", "Domain registered days ago",
                           f"The registry shows this domain was registered on {age['registered']} ({d} days ago). Most phishing domains are this young; many legitimate new sites are too.",
                           40))
            elif d < 30:
                out.append(make_indicator("domain_new", "threat_intel", "Domain registered recently",
                           f"Registered on {age['registered']} ({d} days ago). Young domains are over-represented in phishing.", 25))
            elif d < 90:
                out.append(make_indicator("domain_young", "threat_intel", "Domain is under 3 months old",
                           f"Registered on {age['registered']} ({d} days ago). A weak signal on its own.", 8))
            else:
                out.append(make_indicator("domain_established", "threat_intel", "Domain registered a while ago",
                           f"Registered on {age['registered']} ({d} days ago). Age does not make a site safe: compromised old domains are common.", 0, evidence="inconclusive"))
        elif age["status"] in ("unavailable", "not_found"):
            out.append(make_indicator("domain_age_unknown", "threat_intel", "Domain age unavailable",
                       f"Reason: {age.get('reason', 'no registry record found')}. Result is unaffected by this source.", 0, evidence="inconclusive"))
    if sb:
        if sb["status"] == "malicious":
            out.append(make_indicator("sb_malicious", "threat_intel", "Listed on Google Safe Browsing",
                       "Google Safe Browsing lists this URL as: " + ", ".join(t.replace("_", " ").lower() for t in sb["threats"]) + ".",
                       85, evidence="confirmed"))
        elif sb["status"] == "no_match":
            out.append(make_indicator("sb_none", "threat_intel", "Not on Google Safe Browsing lists",
                       "No match only means no known listing. New phishing pages are often not listed yet. It does NOT mean the URL is safe.", 0, evidence="inconclusive"))
        elif sb["status"] == "unavailable":
            out.append(make_indicator("sb_unavailable", "threat_intel", "Safe Browsing lookup unavailable",
                       f"Reason: {sb.get('reason', 'unknown')}. Result is unaffected by this source.", 0, evidence="inconclusive"))
    return out
