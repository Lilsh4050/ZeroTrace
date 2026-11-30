"""Thin, defensive Gemini REST client (no SDK). Used by the explainer and the AI second opinion.

Never logs or returns the API key. Every failure becomes a status dict; callers fall back gracefully.
"""
from __future__ import annotations

import json
import re
import time

import requests

BASE = "https://generativelanguage.googleapis.com/v1beta"
FALLBACK_MODELS = ["gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-flash-latest", "gemini-flash-lite-latest"]


def _err_msg(resp) -> str:
    """Short, key-free error text from a Google error body (e.g. 'The model is overloaded')."""
    try:
        m = str(resp.json().get("error", {}).get("message", ""))
    except Exception:
        m = ""
    return (" - " + m[:110]) if m else ""


def _candidates(model: str | None) -> list[str]:
    out = []
    for m in [model] + FALLBACK_MODELS:
        if m and m not in out:
            out.append(m)
    return out


def call_gemini(prompt: str, api_key: str | None, model: str | None = None, *, schema: dict | None = None,
                temperature: float = 0.2, max_tokens: int = 500, http_post=None, timeout: float = 12.0, budget: float = 32.0) -> dict:
    if not api_key:
        return {"status": "not_configured", "text": ""}
    post = http_post or requests.post
    last_reason = "unknown"
    started = time.monotonic()
    for m in _candidates(model):
        if time.monotonic() - started > budget:
            break
        gen = {"temperature": temperature, "maxOutputTokens": max_tokens}
        if "2.5" in m and "flash" in m:  # skip hidden 'thinking': much faster, and it cannot eat the output budget
            gen["thinkingConfig"] = {"thinkingBudget": 0}
        use_schema = schema is not None
        for attempt in range(2):  # second attempt = same model without schema if the schema is rejected
            cfg = dict(gen)
            if use_schema:
                cfg["responseMimeType"] = "application/json"
                cfg["responseSchema"] = schema
            body = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": cfg}
            try:
                resp = post(f"{BASE}/models/{m}:generateContent",
                            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                            json=body, timeout=timeout)
            except requests.exceptions.Timeout:
                last_reason = f"no reply from Gemini in time [model {m}]"
                code = -1
                break
            except Exception as e:
                last_reason = f"network error ({type(e).__name__})"
                code = -1
                break
            code = getattr(resp, "status_code", 0)
            if code == 400 and use_schema and attempt == 0:
                use_schema = False
                continue
            break
        if code == -1:  # timeout / network error on this model: try the next one
            continue
        if code == 404:
            last_reason = f"model '{m}' not found"
            continue
        if code in (401, 403):
            return {"status": "unavailable", "text": "", "reason": "API key rejected (HTTP %d)" % code}
        if code in (429, 500, 502, 503, 504):  # busy / over quota on this model: try the next one
            last_reason = (("rate limit reached" if code == 429 else f"Gemini is busy (HTTP {code})") + _err_msg(resp)
                           + f" [model {m}]")
            continue
        if code != 200:
            return {"status": "unavailable", "text": "", "reason": f"HTTP {code}" + _err_msg(resp)}
        try:
            text = resp.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
        except Exception:
            return {"status": "unavailable", "text": "", "reason": "unexpected response format"}
        return {"status": "ok", "text": text, "model": m}
    return {"status": "unavailable", "text": "", "reason": last_reason}


def extract_json(text: str):
    """Parse JSON even if the model wrapped it in markdown fences or extra words."""
    try:
        return json.loads(text)
    except Exception:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                return None
    return None


def check_connection(api_key: str | None, http_get=None, timeout: float = 10.0) -> dict:
    """Diagnostics for the sidebar button: is the key accepted, and which flash models exist?"""
    if not api_key:
        return {"ok": False, "message": "No GEMINI_API_KEY configured."}
    get = http_get or requests.get
    try:
        r = get(f"{BASE}/models", headers={"x-goog-api-key": api_key}, timeout=timeout)
    except Exception:
        return {"ok": False, "message": "Could not reach the Gemini API (network error or timeout)."}
    code = getattr(r, "status_code", 0)
    if code in (400, 401, 403):
        return {"ok": False, "message": f"Key rejected (HTTP {code}). Create a fresh key in Google AI Studio and update the secret."}
    if code != 200:
        return {"ok": False, "message": f"Unexpected response (HTTP {code})."}
    try:
        names = [m["name"].split("/")[-1] for m in r.json().get("models", [])
                 if "generateContent" in m.get("supportedGenerationMethods", [])]
    except Exception:
        return {"ok": False, "message": "Unexpected response format."}
    flash = [n for n in names if "flash" in n][:6]
    return {"ok": True, "message": "Key accepted. Models that can generate: " + (", ".join(flash) or "none with 'flash' found")}
