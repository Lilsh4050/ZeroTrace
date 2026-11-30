"""Transparent, rule-based risk scoring. No ML, no LLM: every point of the score maps to a visible indicator."""
from __future__ import annotations

LOW_MAX = 24
MEDIUM_MAX = 54

LEVEL_HEADLINES = {
    "High": "Strong signs of a scam or phishing attempt. Do not interact.",
    "Medium": "Several suspicious signals. Treat with caution and verify independently.",
    "Low": "No strong risk indicators were found. This is NOT a guarantee of safety.",
}


def combine(weights) -> int:
    """Noisy-OR: independent signals reinforce each other but can never exceed 100."""
    p_safe = 1.0
    for w in weights:
        p_safe *= 1 - min(max(int(w), 0), 95) / 100
    return round(100 * (1 - p_safe))


def level_for(score: int) -> str:
    return "Low" if score <= LOW_MAX else "Medium" if score <= MEDIUM_MAX else "High"


def assess(indicators: list[dict], threat_status: str | None = None) -> dict:
    score = combine(i["weight"] for i in indicators)
    floor_reason = None
    if threat_status == "malicious":
        score, floor_reason = max(score, 90), "Flagged as malicious by multiple security engines (threat intelligence)."
    elif threat_status == "suspicious":
        score, floor_reason = max(score, 60), "Flagged by at least one security engine (threat intelligence)."
    level = level_for(score)
    counts = {"confirmed": 0, "heuristic": 0, "inconclusive": 0, "ai": 0}
    for i in indicators:
        counts[i.get("evidence", "heuristic")] = counts.get(i.get("evidence", "heuristic"), 0) + 1
    return {
        "score": score,
        "level": level,
        "headline": LEVEL_HEADLINES[level],
        "evidence_counts": counts,
        "score_floor_reason": floor_reason,
    }


_ADVICE = {
    "credential_request": "Never share OTPs, PINs, CVV or passwords with anyone. Genuine organisations never ask for them.",
    "digital_arrest": "Hang up. No police, CBI or customs agency arrests anyone over a call or video chat. If you've been targeted, report at cybercrime.gov.in or call the national helpline 1930.",
    "payment_pressure": "Do not pay any 'fee', 'deposit' or 'charge' requested through a message or link.",
    "install_app": "Do not install apps from links or give anyone remote access to your phone or computer.",
    "kyc": "Banks do not update KYC through SMS links. Visit the bank's official app, website or branch directly.",
    "job_scam": "Real employers do not pay for liking videos or ask you to deposit money first. Do not join the group or pay.",
    "prize_lure": "You cannot win a contest you never entered. Ignore it.",
    "account_threat": "Check your account only via the official app or by typing the website address yourself, not through this message.",
    "delivery_utility": "Verify delivery, bill or challan issues on the official portal/app, not through the link provided.",
    "brand_impersonation": "The domain is not an official one for the brand it mentions. Go to the brand's website by typing its address yourself.",
    "typosquat": "The address is a look-alike spelling of a known brand. Do not enter any details.",
    "userinfo_at": "Ignore the text before '@' - the site you would actually visit is the part after it.",
    "risky_download": "Do not download or open the file.",
    "upi_pin_receive": "Receiving money never needs a UPI PIN. Never enter your PIN to 'receive', 'claim' or 'get a refund'.",
    "upi_collect": "Do not approve unexpected UPI collect / payment requests. Approving sends money out.",
    "upi_collect_link": "Do not approve unexpected UPI collect requests.",
    "upi_official_name": "Refunds and support are not handled through personal-style UPI IDs. Contact the company through its official app or website.",
    "upi_prefilled_amount": "Before authorising, read the payee name and amount your own UPI app shows. If you were told you would RECEIVE money, do not pay.",
    "upi_payee_name_claim": "The name inside a payment link is not verified. Trust only the registered name shown by your UPI app.",
    "idn_punycode": "Look-alike characters can imitate real brands. Type the official address yourself.",
}


def recommendations(level: str, indicators: list[dict]) -> list[str]:
    ids = {i["id"] for i in indicators}
    recs: list[str] = []
    if level == "High":
        recs += ["Do not click the link, reply, call back, or download anything.",
                 "Block the sender and delete the message after reporting it."]
    elif level == "Medium":
        recs += ["Do not click or reply until you have verified the sender through an official channel you find yourself.",
                 "If it claims to be from your bank/employer, contact them using the number on their official website or card."]
    else:
        recs += ["Even without red flags, verify unexpected requests through an official channel before acting.",
                 "Keep your browser and phone updated and use multi-factor authentication."]
    for key, text in _ADVICE.items():
        if key in ids and text not in recs:
            recs.append(text)
    if level in ("High", "Medium"):
        recs.append("If you already clicked or shared details: change passwords, contact your bank immediately, and report at cybercrime.gov.in (helpline 1930 in India).")
    return recs
