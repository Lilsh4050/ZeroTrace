"""Explanations. AI is OPTIONAL and strictly an interpreter of findings that already exist.

Design rules (this is where most 'AI security' demos go wrong):
  * The score and every indicator come from deterministic rules - the LLM never decides risk.
  * The LLM receives ONLY indicator titles + the score, never the raw message or URL
    (privacy, and it removes the prompt-injection surface of attacker-written text).
  * The LLM output is labelled 'AI interpretation', length-limited and filtered for
    unsafe 'this is safe' claims. If anything fails we fall back to the rule-based text.
"""
from __future__ import annotations

import re

import requests

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_UNSAFE_CLAIMS = re.compile(r"\b(100% safe|completely safe|totally safe|is safe to|guaranteed safe|definitely safe)\b", re.I)


def rule_based_explanation(analysis: dict) -> str:
    """Deterministic plain-language summary. Always available, no network needed."""
    risk = analysis["risk"]
    inds = [i for i in analysis["indicators"] if i["weight"] > 0]
    lines = [f"**Overall: {risk['level'].upper()} risk ({risk['score']}/100).** {risk['headline']}"]
    if risk.get("score_floor_reason"):
        lines.append(risk["score_floor_reason"])
    if inds:
        lines.append("**Main reasons:**")
        for i in sorted(inds, key=lambda x: -x["weight"])[:4]:
            lines.append(f"- {i['title']}")
        if len(inds) > 4:
            lines.append(f"- ...plus {len(inds) - 4} smaller signal(s). Full details are listed under Evidence.")
    else:
        lines.append("No heuristic indicators fired, but the checks are limited (see 'What this analysis cannot tell you').")
    return "\n\n".join(lines) if len(lines) <= 2 else lines[0] + "\n\n" + "\n".join(lines[1:])


def _prompt(analysis: dict) -> str:
    risk = analysis["risk"]
    bullets = "\n".join(
        f"- [{i['evidence']}] {i['title']}" for i in analysis["indicators"] if i["weight"] > 0
    ) or "- (no indicators fired)"
    return (
        "You are a cybersecurity assistant writing for a non-technical person in India.\n"
        "Below are FINDINGS produced by an automated rule engine. Explain them in simple language "
        "(max 120 words, plain sentences, no markdown headings).\n"
        "STRICT RULES: use only the findings listed; do not invent new threats, domains, companies or statistics; "
        "do not say anything is 'safe'; if the level is Low say that low risk is not a guarantee.\n\n"
        f"Risk level: {risk['level']} (score {risk['score']}/100)\nFindings:\n{bullets}\n"
    )


def explain_with_gemini(analysis: dict, api_key: str | None, model: str = "gemini-2.5-flash",
                        http_post=None, timeout: float = 15.0) -> dict:
    if not api_key:
        return {"status": "not_configured", "text": ""}
    post = http_post or requests.post
    body = {
        "contents": [{"parts": [{"text": _prompt(analysis)}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 400},
    }
    try:
        resp = post(GEMINI_URL.format(model=model), headers={"x-goog-api-key": api_key,
                    "Content-Type": "application/json"}, json=body, timeout=timeout)
    except Exception:
        return {"status": "unavailable", "text": "", "reason": "network error or timeout"}
    code = getattr(resp, "status_code", 0)
    if code != 200:
        return {"status": "unavailable", "text": "", "reason": f"HTTP {code}"}
    try:
        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        return {"status": "unavailable", "text": "", "reason": "unexpected response format"}
    if not text or _UNSAFE_CLAIMS.search(text):
        return {"status": "rejected", "text": "", "reason": "output failed safety filter"}
    return {"status": "ok", "text": text[:1200], "model": model}
