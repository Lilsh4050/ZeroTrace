"""Orchestrates one analysis: validate -> analyse -> (optional) threat intel -> score -> explain."""
from __future__ import annotations

from modules.ai_second_opinion import get_second_opinion, to_indicators
from modules.ai_explainer import explain_with_gemini, rule_based_explanation
from modules.message_analyzer import analyze_message
from modules.risk_engine import assess, recommendations
from modules.upi_analyzer import analyze_upi_input
from modules.reputation import indicators_for, lookup_domain_age, lookup_safe_browsing
from modules.threat_intel import indicator_from_result, lookup_virustotal
from modules.url_analyzer import analyze_url
from utils.helpers import now_iso

LIMITATIONS = [
    "Heuristics can produce false positives (legitimate sites using risky-looking patterns) and false negatives (new or well-crafted attacks).",
    "ZeroTrace never opens the link, so it cannot see the page content, final redirect destination or file contents.",
    "A Low score means 'no strong indicators found', never 'safe'.",
    "The brand/official-domain list is small and incomplete; the eTLD+1 logic is approximate (no full Public Suffix List).",
]


def _finish(analysis: dict, ti_status, ai_key, ai_model, ai_func):
    for i in analysis["indicators"]:
        i.setdefault("source", "url")
    analysis["risk"] = assess(analysis["indicators"], ti_status)
    analysis["recommendations"] = recommendations(analysis["risk"]["level"], analysis["indicators"])
    analysis["explanation"] = rule_based_explanation(analysis)
    analysis["ai"] = {"status": "disabled", "text": ""}
    if ai_key:
        analysis["ai"] = (ai_func or explain_with_gemini)(analysis, ai_key, ai_model)
    analysis["limitations"] = LIMITATIONS
    analysis["generated_at"] = now_iso()
    return analysis


UPI_LIMITATIONS = [
    "A UPI ID or link carries no verified identity. Only your bank / UPI app can show the registered account holder's name.",
    "ZeroTrace cannot tell whether a UPI ID is genuine, only whether it matches risky patterns. A Low score is not a guarantee.",
    "The list of UPI handles is small and incomplete; unknown handles are reported as inconclusive, not as bad.",
]


def run_upi_check(raw: str, *, ai_key=None, ai_model="gemini-2.5-flash", ai_func=None) -> dict:
    res = analyze_upi_input(raw)
    if not res["ok"]:
        return res
    analysis = {"ok": True, "kind": "upi", "input": res["input"], "details": res["details"],
                "indicators": list(res["indicators"]), "url_results": [], "threat_intel": {"status": "not_configured"},
                "checks_run": ["UPI ID / link format", "Handle recognition (static list)", "Refund / official-desk name heuristics"]}
    out = _finish(analysis, None, ai_key, ai_model, ai_func)
    out["limitations"] = UPI_LIMITATIONS
    return out


def _extra_intel(u: dict, sb_key, rdap, age_func=None, sb_func=None):
    """Optional registry-age and Safe Browsing lookups for one analysed URL. Never for internal addresses."""
    if any(i["id"] in ("internal_ip", "dns_internal") for i in u["indicators"]):
        return []
    age = sb = None
    dom = u.get("registered_domain")
    if rdap and dom and "." in dom and not dom.replace(".", "").isdigit():
        age = (age_func or lookup_domain_age)(dom)
    if sb_key:
        sb = (sb_func or lookup_safe_browsing)(u["url"], sb_key)
    return indicators_for(age, sb)


def run_url_check(raw: str, *, resolve_dns=True, resolver=None, vt_key=None, vt_func=None,
                  ai_key=None, ai_model="gemini-2.5-flash", ai_func=None,
                  sb_key=None, rdap=False, age_func=None, sb_func=None) -> dict:
    res = analyze_url(raw, resolve_dns=resolve_dns, resolver=resolver)
    if not res["ok"]:
        return res
    analysis = {"ok": True, "kind": "url", "input": res["input"], "url_results": [res],
                "indicators": list(res["indicators"]), "threat_intel": {"status": "not_configured"}}
    ti_status = None
    internal = any(i["id"] in ("internal_ip", "dns_internal") for i in res["indicators"])
    if vt_key and not internal:  # never send internal addresses to a third party
        ti = (vt_func or lookup_virustotal)(res["url"], vt_key)
        analysis["threat_intel"] = ti
        ind = indicator_from_result(ti)
        if ind:
            analysis["indicators"].append(ind)
        ti_status = ti.get("status")
    analysis["indicators"].extend(_extra_intel(res, sb_key, rdap, age_func, sb_func))
    analysis["checks_run"] = ["URL syntax & structure", "Brand impersonation / typosquatting",
                              "DNS resolution" if resolve_dns else "DNS resolution (skipped)",
                              "Threat intelligence (VirusTotal)" if vt_key else "Threat intelligence (not enabled)"]
    if rdap:
        analysis["checks_run"].append("Domain age (RDAP registry)")
    if sb_key:
        analysis["checks_run"].append("Google Safe Browsing")
    return _finish(analysis, ti_status, ai_key, ai_model, ai_func)


def run_message_check(raw: str, *, resolve_dns=True, resolver=None, vt_key=None, vt_func=None,
                      ai_key=None, ai_model="gemini-2.5-flash", ai_func=None,
                      opinion_key=None, opinion_func=None,
                      sb_key=None, rdap=False, age_func=None, sb_func=None) -> dict:
    res = analyze_message(raw, resolve_dns=resolve_dns, resolver=resolver)
    if not res["ok"]:
        return res
    indicators = list(res["indicators"])
    url_results = res["urls"]
    for u in url_results:
        if u.get("ok"):
            for i in u["indicators"]:
                j = dict(i)
                j["source"] = "url"
                j["subject"] = u["url"]
                indicators.append(j)
    ti_status, ti_all = None, []
    if vt_key:
        for u in [x for x in url_results if x.get("ok")][:3]:
            if any(i["id"] in ("internal_ip", "dns_internal") for i in u["indicators"]):
                continue
            ti = (vt_func or lookup_virustotal)(u["url"], vt_key)
            ti_all.append({"url": u["url"], **ti})
            ind = indicator_from_result(ti)
            if ind:
                ind = dict(ind, source="url", subject=u["url"])
                indicators.append(ind)
            if ti.get("status") == "malicious" or (ti.get("status") == "suspicious" and ti_status != "malicious"):
                ti_status = ti["status"]
    if sb_key or rdap:
        for u in [x for x in url_results if x.get("ok")][:3]:
            for ind in _extra_intel(u, sb_key, rdap, age_func, sb_func):
                indicators.append(dict(ind, source="url", subject=u["url"]))
    spans = list(res["spans"])
    opinion = {"status": "disabled", "tactics": []}
    if opinion_key:  # OPT-IN: message text is sent to Gemini
        opinion = (opinion_func or get_second_opinion)(res["text"], opinion_key, ai_model)
        if opinion.get("status") == "ok":
            ai_inds, ai_spans = to_indicators(opinion, {i["id"] for i in indicators})
            indicators.extend(ai_inds); spans.extend(ai_spans)
    analysis = {"ok": True, "kind": "message", "input": res["text"], "spans": spans, "ai_opinion": opinion,
                "url_results": url_results, "indicators": indicators, "threat_intel": ti_all}
    analysis["checks_run"] = ["Social-engineering language (English + Hinglish)", "Link extraction & URL analysis",
                              "DNS resolution" if resolve_dns else "DNS resolution (skipped)",
                              "Threat intelligence (VirusTotal)" if vt_key else "Threat intelligence (not enabled)"]
    if rdap:
        analysis["checks_run"].append("Domain age (RDAP registry)")
    if sb_key:
        analysis["checks_run"].append("Google Safe Browsing")
    if opinion_key:
        analysis["checks_run"].append("AI second opinion (Gemini, opt-in)")
    return _finish(analysis, ti_status, ai_key, ai_model, ai_func)
