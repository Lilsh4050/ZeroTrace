"""Offline known-phishing domain lookup (snapshot of Phishing.Database ACTIVE domains).

No network at run time: the snapshot ships with the app. A match means the domain was listed
by a community feed at snapshot time - it is confirmed *intelligence*, not a guess, but it can be
stale (domains get taken down or cleaned) and it cannot know about brand-new campaigns.
"""
from __future__ import annotations

import gzip
import os
from functools import lru_cache

_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
# Shared platforms: never treat the whole platform as phishing because one subdomain is listed.
_NEVER_WHOLE = {"000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "github.io", "netlify.app",
                "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "herokuapp.com", "glitch.me",
                "google.com", "microsoft.com", "amazon.com", "apple.com", "facebook.com", "wordpress.com"}


@lru_cache(maxsize=1)
def _load() -> frozenset:
    path = os.path.join(_DIR, "phishing_domains.txt.gz")
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as f:
            return frozenset(l.strip().lower() for l in f if l.strip() and not l.startswith("#"))
    except OSError:
        return frozenset()


def snapshot_info() -> dict:
    try:
        d = open(os.path.join(_DIR, "phishing_domains.date")).read().strip()
    except OSError:
        d = "unknown"
    return {"entries": len(_load()), "snapshot_date": d, "source": "Phishing.Database (ACTIVE domains)"}


def match(host: str, entries=None) -> str | None:
    """Return the listed domain that `host` equals or is a subdomain of, else None."""
    entries = _load() if entries is None else entries
    host = (host or "").lower().strip(".")
    labels = host.split(".")
    for i in range(len(labels) - 1):          # never match a bare TLD
        cand = ".".join(labels[i:])
        if cand in entries and not (cand in _NEVER_WHOLE and cand != host):
            return cand
    return None
