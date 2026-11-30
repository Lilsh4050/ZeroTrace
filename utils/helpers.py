"""Small shared helpers: indicator factory, HTML-safe highlighting, rate limiter, secrets."""
from __future__ import annotations

import html
import os
import time
from datetime import datetime, timezone

# Evidence classes - the core of ZeroTrace's "verifiable trust" idea.
EVIDENCE_LABELS = {
    "confirmed": "Confirmed threat intelligence",
    "heuristic": "Heuristic indicator",
    "inconclusive": "Inconclusive / unknown",
    "ai": "AI interpretation",
}


def make_indicator(id, category, title, detail, weight, evidence="heuristic", **extra):
    ind = {
        "id": id,
        "category": category,
        "title": title,
        "detail": detail,
        "weight": int(weight),
        "evidence": evidence,
    }
    ind.update(extra)
    return ind


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def get_secret(name: str):
    """Env var first, then Streamlit secrets (if available). Never logged or printed."""
    val = os.environ.get(name)
    if val:
        return val
    try:
        import streamlit as st

        v = st.secrets.get(name)
        return v or None
    except Exception:
        return None


def highlight_html(text: str, spans) -> str:
    """Return HTML with spans wrapped in <mark>. All user text is HTML-escaped (XSS-safe)."""
    cleaned = sorted(
        [s for s in spans if 0 <= s["start"] < s["end"] <= len(text)],
        key=lambda s: (s["start"], -s["end"]),
    )
    merged = []
    for s in cleaned:
        if merged and s["start"] < merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], s["end"])
            if s.get("label") and s["label"] not in merged[-1]["label"]:
                merged[-1]["label"] += " + " + s["label"]
        else:
            merged.append({"start": s["start"], "end": s["end"], "label": s.get("label", "")})
    out, pos = [], 0
    for m in merged:
        out.append(html.escape(text[pos:m["start"]]))
        out.append(
            f'<mark class="zt-mark" title="{html.escape(m["label"], quote=True)}">'
            f'{html.escape(text[m["start"]:m["end"]])}</mark>'
        )
        pos = m["end"]
    out.append(html.escape(text[pos:]))
    return "".join(out).replace("\n", "<br>")


class RateLimiter:
    """Sliding-window limiter. In the app it is kept per browser session (see README limitations)."""

    def __init__(self, max_calls: int = 15, window_seconds: int = 600):
        self.max_calls = max_calls
        self.window = window_seconds
        self.calls: list[float] = []

    def allow(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        self.calls = [t for t in self.calls if now - t < self.window]
        if len(self.calls) >= self.max_calls:
            return False
        self.calls.append(now)
        return True

    def retry_after(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        if not self.calls:
            return 0
        return max(0, int(self.window - (now - min(self.calls))))
