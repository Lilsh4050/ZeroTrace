"""Decide whether pasted input is a link, a UPI ID / pay link, or a free-text message."""
from __future__ import annotations

import re

_UPI_ID = re.compile(r"^[\w.\-]{2,256}@[a-zA-Z][\w.\-]{1,63}$")
_URLISH = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.\-]*://\S+|(?:[\w\-]+\.)+[a-zA-Z]{2,}(?:[:/?#]\S*)?|\d{1,3}(?:\.\d{1,3}){3}(?:[:/?#]\S*)?)$")


def detect_kind(text: str) -> str:
    """Return 'url', 'upi' or 'message'. Empty input -> 'message' (the validator reports the error)."""
    t = (text or "").strip()
    if not t:
        return "message"
    if t.lower().startswith("upi://"):
        return "upi"
    if " " not in t and "\n" not in t:
        if _UPI_ID.match(t) and "://" not in t:
            return "upi"
        if _URLISH.match(t):
            return "url"
    return "message"
