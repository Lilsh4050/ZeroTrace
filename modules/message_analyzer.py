"""Social-engineering analysis of pasted SMS / email / chat messages (English + Hinglish)."""
from __future__ import annotations

import re

from modules.upi_analyzer import analyze_upi_item, extract_upi_items
from modules.url_analyzer import analyze_url
from utils.helpers import make_indicator
from utils.validators import validate_message

MAX_URLS = 5

_NEG = re.compile(r"(do not|don't|dont|never|nahi|mat\b|मत|नहीं|कभी|न करें|ना करें|न बताएं|ना बताएं)", re.I)

# (id, title, explanation, weight, regex, needs_negation_guard)
_NEG_AFTER = re.compile(r"^\s{0,2}(न करें|ना करें|न बताएं|ना बताएं|न बताओ|न भेजें|मत|नहीं)")
_F = re.I | re.S
RULES = [
    ("urgency", "Urgency / time pressure",
     "Scammers rush you so you act before thinking. Legitimate organisations rarely demand action 'immediately'.", 15,
     r"\b(urgent(ly)?|immediately|right now|act now|last (chance|warning|reminder)|final notice|expires? (today|tonight|soon)|within \d+ ?(hours?|hrs?|minutes?|mins?)|today only|abhi|turant|jaldi|aaj hi)\b", False),
    ("account_threat", "Threat to block / suspend your account",
     "Threatening to close, freeze or disconnect something is a classic fear tactic.", 28,
     r"(account|a/c|card|sim|number|service|wallet|upi|khata)\b.{0,40}?(block(ed)?|suspend(ed)?|deactivat\w*|clos(ed|ure)|freez\w*|disconnect\w*|terminat\w*|expire[sd]?|band ho)|(block(ed)?|suspend(ed)?|deactivat\w*)\b.{0,30}?(account|a/c|card|sim|khata)", False),
    ("kyc", "KYC / PAN / Aadhaar 'update' request",
     "Fake 'KYC expired' messages are among the most common banking scams in India. Real banks do not ask you to update KYC through a link in an SMS.", 22,
     r"\b(re-?kyc|kyc|pan (card )?(update|link|verification)|aadhaar (update|link|verification)|update (your )?(pan|aadhaar|kyc))\b", False),
    ("credential_request", "Asks for OTP / PIN / password / card details",
     "No genuine bank, government body or company will ask you to share an OTP, PIN, CVV or password.", 30,
     r"\b(otp|one[- ]time password|cvv|upi pin|mpin|pin|password|passcode|card number|net ?banking|login (details|credentials))\b.{0,50}?\b(share|send|enter|provide|verify|confirm|tell|bata\w*)\b|\b(share|send|enter|provide|verify|confirm|tell|bata\w*)\b.{0,40}?\b(otp|one[- ]time password|cvv|upi pin|mpin|pin|password|passcode|card number)\b", True),
    ("authority", "Mentions an authority or institution often impersonated",
     "Names of banks, regulators or agencies are used to borrow trust. On its own this is normal (real messages mention them too).", 8,
     r"\b(rbi|reserve bank|sbi|hdfc|icici|axis bank|income tax|it department|cbi|enforcement directorate|police|cyber ?crime|customs|narcotics|trai|uidai|epfo|npci|irctc|supreme court|government of india|ministry)\b", False),
    ("digital_arrest", "'Digital arrest' / law-enforcement threat pattern",
     "Fraudsters pose as police/CBI/customs, claim a parcel or SIM is linked to a crime and demand money or a video call. No agency arrests people over a call or video chat.", 45,
     r"(digital arrest|arrest warrant|money laundering|narcotics|drugs? (found|in|parcel)|parcel (seized|held|detained)|(cbi|police|customs|cyber ?crime|ed)\b.{0,60}?(case|fir|warrant|arrest)|video call.{0,40}?(police|cbi|officer|investigation))", False),
    ("prize_lure", "Prize / reward / cashback lure",
     "Unexpected winnings or rewards are bait to get your details or a 'fee'.", 25,
     r"\b(you (have )?won|congratulations|lottery|lucky (draw|winner)|prize|jackpot|reward points?|cashback|claim (your )?(reward|prize|gift|refund)|free (gift|iphone|recharge)|gift card|inaam)\b", False),
    ("refund_lure", "Refund / reversal lure",
     "'Claim your refund' messages are used to steal bank or card details.", 15,
     r"\b(refund|tax refund|excess (amount|charge)|reversal)\b.{0,40}?\b(claim|click|link|verify|apply)\b", False),
    ("payment_pressure", "Asks for a payment or 'fee'",
     "Requests for processing, customs, registration or redelivery fees are advance-fee fraud signals.", 20,
     r"\b(processing|registration|customs|clearance|redelivery|release|security|handling) (fee|charge|deposit)s?\b|\bupi (collect|request)\b|\b(pay|send|transfer|deposit)\b.{0,40}?(₹|rs\.?|inr)\s?\d", False),
    ("job_scam", "Work-from-home / task-job scam pattern",
     "Easy daily income for liking videos, rating hotels or Telegram tasks is a widespread prepaid-task fraud.", 30,
     r"(part[- ]time (job|work)|work from home|earn (up to )?(₹|rs\.?)?\s?\d[\d,]*\s*(/|per|a)\s*(day|daily|hour|week)|(like|subscribe|rate|review).{0,30}?(videos?|products?|hotels?|youtube|google maps)|(telegram|whatsapp) (group|channel|task)|task[- ]based|daily (income|salary))", False),
    ("delivery_utility", "Delivery / utility / e-challan pretext",
     "Fake 'address incomplete', 'electricity will be cut tonight' or 'pending e-challan' notices lead to payment-stealing pages.", 20,
     r"(package|parcel|shipment|courier|consignment).{0,60}?(address|incomplete|undelivered|held|pending|reschedule|redeliver|customs)|(electricity|power|bijli) (bill|connection).{0,60}?(disconnect|cut|tonight|updated)|(e-?challan|traffic (fine|challan)|parivahan).{0,40}?(pay|due|pending|link)", False),
    ("install_app", "Asks you to install an app or remote-access tool",
     "Fake bank/KYC apps (.apk) and remote-access tools (AnyDesk, TeamViewer) let attackers read OTPs and control your phone.", 30,
     r"\b\S+\.apk\b|\b(anydesk|teamviewer|quicksupport|airdroid)\b|(download|install).{0,30}?\b(app|apk)\b.{0,30}?(link|below|verify|update|kyc)", False),
    ("callback", "Pushes you to call / WhatsApp an unknown number",
     "Moving the conversation to a phone or chat number is how scammers take over.", 10,
     r"\b(call|contact|whatsapp|dial|reach)\b.{0,40}?(\+?\d[\d \-]{8,})", False),
    ("click_link", "Instructs you to click a link",
     "Messages that exist mainly to push a click are a hallmark of phishing.", 8,
     r"\b(click|tap|open|visit|follow)\b.{0,25}?\b(link|below|here|url)\b|link (par|pe) click|neeche (diye|di) gaye link", False),
    ("upi_pin_receive", "Asks for your UPI PIN to 'receive' money",
     "Receiving money NEVER needs a PIN. Entering your UPI PIN authorises a payment OUT of your account.", 45,
     r"\b(enter|put|type|share|dalo|daalo)\b.{0,25}?(upi )?pin\b.{0,50}?(receive|credit|refund|get (the )?money|claim)|\b(receive|refund|credit|claim)\b.{0,40}?\b(enter|put|type)\b.{0,20}?(upi )?pin\b|पिन.{0,30}?(डालें|दर्ज|भेजें).{0,40}?(पैसे|रिफंड|प्राप्त|पाने)", True),
    ("upi_collect", "Asks you to approve a UPI collect / payment request",
     "Approving a 'collect request' sends money from your account, even if the message says you will receive it.", 35,
     r"\b(approve|accept|authori[sz]e)\b.{0,30}?(collect|payment|upi) request|collect request.{0,40}?(approve|accept|pin)|(कलेक्ट|पेमेंट) रिक्वेस्ट.{0,30}?(स्वीकार|अप्रूव|एक्सेप्ट)", True),
    ("generic_greeting", "Impersonal greeting",
     "'Dear customer' style greetings suggest a mass-mailed template rather than a message from an organisation that knows you.", 5,
     r"^\s*(dear|respected) (customer|user|sir|madam|client|valued)", False),
]
HINDI = {
    "urgency": r"तुरंत|अभी|जल्दी|आज ही|आखिरी (मौका|चेतावनी)|\d+ घंटे (में|के अंदर)",
    "account_threat": r"(खाता|अकाउंट|कार्ड|सिम|बिजली (कनेक्शन)?).{0,40}?(बंद|ब्लॉक|सस्पेंड|निलंबित|फ्रीज|डिस्कनेक्ट|कट)",
    "kyc": r"केवाईसी|के\.?वाई\.?सी|पैन (कार्ड )?(अपडेट|लिंक)|आधार (अपडेट|लिंक|सत्यापन)",
    "credential_request": r"(ओटीपी|पिन|पासवर्ड|सीवीवी|कार्ड नंबर).{0,50}?(शेयर|बताएं|बताओ|भेजें|भेजो|दर्ज|डालें|साझा)|(शेयर|बताएं|बताओ|भेजें|भेजो|दर्ज|डालें|साझा).{0,40}?(ओटीपी|पिन|पासवर्ड|सीवीवी)",
    "authority": r"रिज़र्व बैंक|आरबीआई|भारतीय स्टेट बैंक|एसबीआई|आयकर विभाग|सीबीआई|साइबर ?क्राइम|कस्टम|ट्राई|यूआईडीएआई|ईपीएफओ",
    "digital_arrest": r"डिजिटल अरेस्ट|गिरफ्तारी वारंट|मनी लॉन्ड्रिंग|नारकोटिक्स|पार्सल.{0,30}?(जब्त|पकड़ा)|(सीबीआई|पुलिस|कस्टम|साइबर ?क्राइम).{0,60}?(केस|एफआईआर|वारंट)|वीडियो कॉल.{0,40}?(पुलिस|सीबीआई|अधिकारी|जांच)",
    "prize_lure": r"बधाई हो|आपने जीत|लॉटरी|इनाम|कैशबैक|रिवॉर्ड|मुफ्त (गिफ्ट|रिचार्ज)",
    "payment_pressure": r"(शुल्क|फीस|चार्ज|जमा).{0,40}?(₹|रु\.?|रुपये)\s?\d|(₹|रु\.?|रुपये)\s?\d+.{0,30}?(जमा करें|भेजें|ट्रांसफर)",
    "job_scam": r"पार्ट[- ]?टाइम (जॉब|काम|नौकरी)|घर बैठे (कमाएं|कमाओ|काम)|टेलीग्राम (ग्रुप|चैनल)|वीडियो (लाइक|देखकर).{0,20}?कमा",
    "click_link": r"लिंक पर क्लिक|नीचे दिए गए लिंक|इस लिंक",
    "generic_greeting": r"प्रिय (ग्राहक|उपयोगकर्ता)|आदरणीय (ग्राहक|उपयोगकर्ता)",
}
_COMPILED = [(i, t, d, w, re.compile(f"(?:{p})|(?:{HINDI[i]})" if i in HINDI else p, _F | re.M), g) for i, t, d, w, p, g in RULES]

_URL_RE = re.compile(r"""(?i)(?<![@\w.\-])((?:https?://|www\.)[^\s<>"']+)""")
_BARE_TLDS = (
    "com|in|net|org|co|io|me|ly|top|xyz|tk|ml|ga|cf|gq|click|support|work|rest|info|biz|site|online|"
    "link|live|app|cc|us|uk|vip|cam|icu|buzz|sbs|cfd|shop|store|zip|mov|loan|win|bid"
)
_BARE_RE = re.compile(rf"(?i)(?<![@\w.\-/])((?:[a-z0-9][a-z0-9\-]*\.)+(?:{_BARE_TLDS})(?::\d+)?(?:/[^\s<>\"']*)?)(?![\w@])")


def extract_urls(text: str) -> list[tuple[str, int, int]]:
    found, seen = [], []
    for m in list(_URL_RE.finditer(text)) + list(_BARE_RE.finditer(text)):
        s, e = m.start(1), m.end(1)
        if any(s >= a and e <= b for _, a, b in found):
            continue
        raw = m.group(1).rstrip(".,;:!?)]}\"'")
        e = s + len(raw)
        if raw.lower() in seen:
            continue
        seen.append(raw.lower())
        found.append((raw, s, e))
    return sorted(found, key=lambda x: x[1])


def analyze_message(raw: str, resolve_dns: bool = True, resolver=None) -> dict:
    from utils.validators import ValidationError

    try:
        text = validate_message(raw)
    except ValidationError as e:
        return {"ok": False, "error": str(e)}

    indicators, spans = [], []
    for rid, title, detail, weight, rx, guard in _COMPILED:
        matches = []
        for m in rx.finditer(text):
            ctx = text[max(0, m.start() - 20): m.end()]
            if guard and (_NEG.search(ctx) or _NEG_AFTER.match(text[m.end(): m.end() + 14])):
                continue  # e.g. "Do not share your OTP" is a legitimate warning
            matches.append({"start": m.start(), "end": m.end(), "text": m.group(0)[:80]})
        if matches:
            indicators.append(make_indicator(
                rid, "message", title, detail, weight, source="message",
                matches=[x["text"] for x in matches[:3]]))
            spans.extend({"start": x["start"], "end": x["end"], "label": title} for x in matches)

    letters = [c for c in text if c.isalpha()]
    if (len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.5) or text.count("!") >= 3:
        indicators.append(make_indicator(
            "shouting", "message", "Aggressive formatting (CAPITALS / many '!')",
            "Shouting is used to create alarm.", 5, source="message"))

    urls = extract_urls(text)
    url_results = []
    for raw_url, s, e in urls[:MAX_URLS]:
        r = analyze_url(raw_url, resolve_dns=resolve_dns, resolver=resolver)
        r["span"] = {"start": s, "end": e}
        url_results.append(r)
        if r.get("ok") and r["indicators"]:
            spans.append({"start": s, "end": e, "label": "Link with risk indicators"})
        elif r.get("ok"):
            spans.append({"start": s, "end": e, "label": "Link (no indicators found)"})
    if len(urls) > MAX_URLS:
        indicators.append(make_indicator(
            "many_links", "message", f"{len(urls)} links in one message",
            f"Only the first {MAX_URLS} were analysed.", 5, evidence="inconclusive", source="message"))

    for kind, value, s_, e_ in extract_upi_items(text):
        found = analyze_upi_item(kind, value)
        for i in found:
            i["source"] = "upi"; i["subject"] = value[:60]
        indicators.extend(found)
        spans.append({"start": s_, "end": e_, "label": "UPI ID / payment link" + (" with risk indicators" if found else "")})

    return {
        "ok": True,
        "text": text,
        "indicators": indicators,
        "spans": spans,
        "urls": url_results,
    }
