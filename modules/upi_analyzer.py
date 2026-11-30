"""UPI payment-link and UPI ID (VPA) analysis. Static, offline, never contacts anyone.

Important honesty note: a UPI ID or a upi:// link carries NO verified identity. The payee name
inside a link is whatever the sender typed. Only the user's own bank / UPI app can show the
registered account holder's name, so ZeroTrace flags risky patterns and tells users to check
that name before paying. It never claims an ID is 'genuine'.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote_plus, urlsplit

from utils.helpers import make_indicator

# Static, INCOMPLETE list of common UPI handles. Unknown handle => 'inconclusive', never 'bad'.
KNOWN_HANDLES = {
    "ybl", "ibl", "axl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "apl", "upi",
    "sbi", "icici", "axisbank", "hdfcbank", "pnb", "cnrb", "kotak", "yesbank", "fbl",
    "idfcfirst", "idfcbank", "indus", "rbl", "aubank", "ikwik", "freecharge", "airtel",
    "jio", "postbank", "barodampay", "unionbank", "boi", "federal", "dbs", "hsbc", "sc",
}
OFFICIAL_SOUNDING = [
    "refund", "support", "care", "helpdesk", "customer", "kyc", "govt", "official",
    "cashback", "reward", "prize", "lottery", "claim", "verify", "rbi", "income.?tax", "customs",
]
UPI_CONTEXT = re.compile(r"(?i)\b(upi|gpay|google ?pay|phonepe|paytm|bhim|collect request|vpa|pay(?:ment)?|refund|scan)\b|यूपीआई|पेमेंट")

_VPA = r"[a-z0-9][a-z0-9._\-]{1,63}@[a-z][a-z0-9]{2,30}"
VPA_FULL = re.compile(rf"^{_VPA}$", re.I)
_VPA_FIND = re.compile(rf"(?i)(?<![\w.\-/:@=&?]){_VPA}(?![\w.@\-]|\.[a-z])")
_LINK_FIND = re.compile(r"(?i)\bupi://[^\s<>\"']+")
_OFFICIAL_RX = re.compile("(?i)(" + "|".join(OFFICIAL_SOUNDING) + ")")


def analyze_vpa(vpa: str) -> list[dict]:
    ind: list[dict] = []
    if not VPA_FULL.match(vpa):
        return [make_indicator("upi_bad_format", "upi", "Malformed UPI ID",
                               "A UPI ID looks like name@bank. This one does not match that format.", 15)]
    name, handle = vpa.lower().rsplit("@", 1)
    if handle not in KNOWN_HANDLES:
        ind.append(make_indicator(
            "upi_unknown_handle", "upi", f"Unrecognised UPI handle '@{handle}'",
            "ZeroTrace's built-in list of handles is small and incomplete, so this may be perfectly normal. Treated as unknown, not as bad.",
            8, evidence="inconclusive"))
    if _OFFICIAL_RX.search(name):
        ind.append(make_indicator(
            "upi_official_name", "upi", "UPI ID name sounds like a refund / support / official desk",
            "Genuine refunds, KYC and customer care are not handled by asking you to pay or share a personal-style UPI ID. "
            "Names like this are used to look official. Weak signal on its own (some real merchants use such names).",
            30))
    return ind


def analyze_upi_link(link: str) -> tuple[list[dict], dict]:
    ind: list[dict] = []
    details: dict = {"type": "upi link"}
    try:
        parts = urlsplit(link)
        qs = {k.lower(): v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    except ValueError:
        return [make_indicator("upi_bad_link", "upi", "Malformed UPI link", "The link could not be parsed.", 15)], details
    action = (parts.netloc or parts.path.strip("/")).lower()
    details["action"] = action
    pa, pn, am = qs.get("pa", ""), unquote_plus(qs.get("pn", "")), qs.get("am", "")
    details.update({"payee_id": pa, "payee_name_in_link": pn, "amount_prefilled": bool(am), "amount": am})
    if action not in ("pay", "collect"):
        ind.append(make_indicator("upi_odd_action", "upi", f"Unusual UPI action '{action}'",
                                  "Normal payment links use 'upi://pay'.", 15))
    if action == "collect":
        ind.append(make_indicator("upi_collect_link", "upi", "UPI 'collect' link",
                                  "Collect links ask for money from you. Never approve one you did not expect.", 30))
    if not pa:
        ind.append(make_indicator("upi_no_payee", "upi", "No payee UPI ID in the link", "A payment link should name who is being paid.", 15))
    else:
        ind.extend(analyze_vpa(pa))
    if am:
        ind.append(make_indicator(
            "upi_prefilled_amount", "upi", "Payment amount is pre-filled",
            f"The link pre-fills an amount ({am[:12]}). Scammers use pre-filled links so you pay money you believe you are receiving or being refunded.", 15))
    if pn and _OFFICIAL_RX.search(pn):
        ind.append(make_indicator(
            "upi_payee_name_claim", "upi", "Payee name in the link claims to be an official / refund desk",
            "The payee name inside a UPI link is typed by whoever made the link and is NOT verified. Check the registered name your UPI app shows before paying.", 30))
    return ind, details


def extract_upi_items(text: str) -> list[tuple[str, str, int, int]]:
    """Return (kind, value, start, end) for upi:// links and UPI IDs found in a message."""
    items, taken = [], []
    for m in _LINK_FIND.finditer(text):
        v = m.group(0).rstrip(".,;:!?)")
        items.append(("link", v, m.start(), m.start() + len(v))); taken.append((m.start(), m.end()))
    has_ctx = bool(UPI_CONTEXT.search(text))
    seen = set()
    for m in _VPA_FIND.finditer(text):
        if any(a <= m.start() < b for a, b in taken):
            continue
        handle = m.group(0).rsplit("@", 1)[1].lower()
        if handle in KNOWN_HANDLES or has_ctx:
            if m.group(0).lower() not in seen:
                seen.add(m.group(0).lower())
                items.append(("vpa", m.group(0), m.start(), m.end()))
    return sorted(items, key=lambda x: x[2])


def analyze_upi_item(kind: str, value: str) -> list[dict]:
    return analyze_upi_link(value)[0] if kind == "link" else analyze_vpa(value)


def analyze_upi_input(raw: str) -> dict:
    """Standalone check of a single UPI ID or upi:// link."""
    text = (raw or "").strip()
    if not text:
        return {"ok": False, "error": "Please enter a UPI ID (name@bank) or a upi://pay link."}
    if len(text) > 512 or re.search(r"[\x00-\x1f\x7f\s]", text):
        return {"ok": False, "error": "Input must be a single UPI ID or link without spaces (max 512 characters)."}
    if text.lower().startswith("upi://"):
        ind, details = analyze_upi_link(text)
    elif VPA_FULL.match(text):
        ind, details = analyze_vpa(text), {"type": "upi id", "payee_id": text}
    else:
        return {"ok": False, "error": "That does not look like a UPI ID (name@bank) or a upi://pay link."}
    for i in ind:
        i["source"] = "upi"
    return {"ok": True, "input": text, "indicators": ind, "details": details}
