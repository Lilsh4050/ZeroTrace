"""ZeroTrace - AI-assisted digital trust & cybersecurity assessment (Streamlit UI)."""
from __future__ import annotations

import html

import streamlit as st

from modules.pipeline import run_message_check, run_upi_check, run_url_check
from modules.report_generator import to_json, to_markdown
from modules.gemini_client import check_connection
from utils.helpers import EVIDENCE_LABELS, RateLimiter, get_secret, highlight_html
from utils.validators import MAX_MESSAGE_LEN, MAX_URL_LEN

st.set_page_config(page_title="ZeroTrace - Digital Trust Assessment", page_icon="🛡️", layout="wide")

CSS = """
<style>
.block-container{padding-top:2rem;max-width:1150px}
.zt-hero{background:linear-gradient(135deg,#0f2a43 0%,#0b1220 60%);border:1px solid #1f3a5a;border-radius:16px;padding:1.4rem 1.6rem;margin-bottom:1rem}
.zt-hero h1{margin:0;font-size:2rem;letter-spacing:.3px}
.zt-hero h1 span{color:#22d3ee}
.zt-hero p{margin:.4rem 0 0;color:#9fb3c8}
.zt-gauge{border-radius:14px;padding:1.1rem 1.3rem;border:1px solid;margin:.5rem 0 1rem}
.zt-gauge .zt-score{font-size:3rem;font-weight:800;line-height:1}
.zt-gauge .zt-score span{font-size:1.1rem;font-weight:500;opacity:.7}
.zt-gauge .zt-level{font-weight:700;letter-spacing:1px;margin-top:.2rem}
.zt-gauge .zt-head{margin-top:.4rem;opacity:.9}
.zt-bar{height:8px;border-radius:8px;background:#ffffff22;margin-top:.7rem;overflow:hidden}
.zt-bar div{height:100%}
.zt-low{background:#06281b;border-color:#16a34a;color:#86efac}.zt-low .zt-bar div{background:#22c55e}
.zt-medium{background:#2d2008;border-color:#f59e0b;color:#fcd34d}.zt-medium .zt-bar div{background:#f59e0b}
.zt-high{background:#2f0d10;border-color:#ef4444;color:#fca5a5}.zt-high .zt-bar div{background:#ef4444}
.zt-badge{display:inline-block;font-size:.72rem;font-weight:700;padding:.12rem .55rem;border-radius:999px;margin-right:.4rem;vertical-align:middle}
.zt-b-confirmed{background:#7f1d1d;color:#fecaca}.zt-b-heuristic{background:#78350f;color:#fde68a}
.zt-b-inconclusive{background:#374151;color:#e5e7eb}.zt-b-ai{background:#312e81;color:#c7d2fe}
.zt-card{background:#121a2b;border:1px solid #223049;border-radius:12px;padding:.8rem 1rem;margin:.45rem 0}
.zt-card .zt-t{font-weight:600}.zt-card .zt-d{color:#b6c3d4;margin-top:.25rem;font-size:.93rem}
.zt-card .zt-w{float:right;color:#7f93ab;font-size:.8rem}
mark.zt-mark{background:#f59e0b55;color:#fff;border-radius:4px;padding:0 3px;border-bottom:2px solid #f59e0b}
.zt-msgbox{background:#0e1626;border:1px solid #223049;border-radius:12px;padding:1rem;line-height:1.7;font-size:.97rem}
.zt-legend span{margin-right:.2rem}
[data-testid="stMetricValue"]{font-size:1.35rem}
[data-testid="stSidebar"] li{font-size:.85rem;color:#9fb3c8}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------- state
if "limiter" not in st.session_state:
    st.session_state.limiter = RateLimiter(max_calls=15, window_seconds=600)

VT_KEY = get_secret("VT_API_KEY")
GEMINI_KEY = get_secret("GEMINI_API_KEY")
GEMINI_MODEL = get_secret("GEMINI_MODEL") or "gemini-2.5-flash"

SAMPLES_URL = {
    "Look-alike bank login": "http://sbi-kyc-update.verify-secure.top/login",
    "Typosquatted PayPal": "https://paypa1-account-verify.xyz/update?next=https://example.com",
    "'@' trick": "http://www.google.com@login-check.example.net/signin",
    "Raw IP + APK": "http://203.0.113.7/kyc/update.apk",
    "Normal site": "https://www.wikipedia.org/",
}
SAMPLES_MSG = {
    "Fake KYC SMS": "Dear customer, your SBI account will be BLOCKED today. Update KYC immediately: http://sbi-kyc-update.verify-secure.top/login and share OTP to verify.",
    "Digital arrest": "This is CBI. A parcel with narcotics is linked to your Aadhaar. Digital arrest warrant issued. Join video call now and pay Rs 50000 to clear the case.",
    "Hinglish lure": "Aapka khata band ho jayega, abhi KYC update karo. Neeche diye gaye link par click karo: bit.ly/3kyc-bank",
    "Task-job scam": "Part-time work from home! Earn Rs 5000 per day by liking YouTube videos. Join our Telegram group, WhatsApp HR +91 98xxxxxx12.",
    "Hindi scam": "आपका खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें और ओटीपी शेयर करें। डिजिटल अरेस्ट से बचने के लिए अभी कॉल करें।",
    "UPI PIN lure": "Congratulations! To receive your Rs 4999 refund, approve the collect request and enter your UPI PIN. Pay to refund.desk@ybl now.",
    "Genuine OTP SMS": "Your OTP is 482913 for your transaction of Rs 1,250. Do not share it with anyone. - HDFC Bank",
}

SAMPLES_UPI = {
    "Refund-lure link": "upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999&cu=INR",
    "Support-style UPI ID": "customer.care.help@paytm",
    "Ordinary-looking ID": "rahul.sharma@oksbi",
}


def sample_buttons(samples, target, prefix, per_row=4):
    items = list(samples.items())
    for i in range(0, len(items), per_row):
        chunk = items[i:i + per_row]
        for c, (name, val) in zip(st.columns(per_row), chunk):
            c.button(name, key=f"{prefix}_{name}", on_click=_set, args=(target, val), use_container_width=True)


def _set(key, value):
    st.session_state[key] = value


# ---------------------------------------------------------------- rendering
def badge(evidence: str) -> str:
    return f'<span class="zt-badge zt-b-{evidence}">{html.escape(EVIDENCE_LABELS[evidence])}</span>'


def render_gauge(risk):
    lvl = risk["level"]
    caption = "LOW-RISK INDICATORS" if lvl == "Low" else f"{lvl.upper()} RISK"
    st.markdown(
        f'<div class="zt-gauge zt-{lvl.lower()}"><div class="zt-score">{risk["score"]}<span>/100</span></div>'
        f'<div class="zt-level">{caption}</div><div class="zt-head">{html.escape(risk["headline"])}</div>'
        f'<div class="zt-bar"><div style="width:{risk["score"]}%"></div></div></div>',
        unsafe_allow_html=True,
    )


def render_indicator(i):
    subj = f' <small>({html.escape(i["subject"][:60])})</small>' if i.get("subject") else ""
    st.markdown(
        f'<div class="zt-card"><span class="zt-w">+{i["weight"]}</span>{badge(i["evidence"])}'
        f'<span class="zt-t">{html.escape(i["title"])}</span>{subj}'
        f'<div class="zt-d">{html.escape(i["detail"])}</div></div>',
        unsafe_allow_html=True,
    )


def render_result(a, key):
    if not a.get("ok"):
        st.error(a.get("error", "Could not analyse this input."))
        return
    render_gauge(a["risk"])

    if a["kind"] == "message":
        st.markdown("##### Message with highlighted signals")
        st.markdown(f'<div class="zt-msgbox">{highlight_html(a["input"], a["spans"])}</div>', unsafe_allow_html=True)
        st.caption("Hover over a highlight to see why it was flagged. Links are shown as text and never opened.")
    elif a["kind"] == "upi":
        d = a["details"]
        st.markdown("##### What was found in the input")
        st.code("\n".join(f"{k}: {v}" for k, v in d.items() if v not in ("", None)), language="text")
        st.caption("The payee name inside a UPI link is typed by whoever created it and is not verified. Check the registered name your own UPI app shows before paying.")
    else:
        u = a["url_results"][0]
        c1, c2, c3 = st.columns(3)
        c1.metric("Registered domain", u["registered_domain"])
        c2.metric("Protocol", u["scheme"].upper())
        c3.metric("DNS", {"ok": "Resolves", "nxdomain": "No record", "skipped": "Skipped", "ip_literal": "IP literal"}.get(u["dns"]["status"], "Unknown"))

    st.markdown("##### Plain-language explanation")
    st.markdown(a["explanation"])
    ai = a.get("ai", {})
    if ai.get("status") == "ok":
        st.markdown(f'<div class="zt-card">{badge("ai")}<div class="zt-d">{html.escape(ai["text"])}</div>'
                    f'<div class="zt-d"><i>Generated from the findings above only. It does not change the score.</i></div></div>',
                    unsafe_allow_html=True)
    elif ai.get("status") not in ("disabled", None):
        st.caption(f"AI explanation unavailable ({ai.get('reason', ai['status'])}). The rule-based explanation above is unaffected.")

    op = a.get("ai_opinion", {})
    if op.get("status") == "ok":
        st.markdown(f'<div class="zt-card">{badge("ai")}<span class="zt-t">AI second opinion</span>'
                    f'<div class="zt-d">{html.escape(op.get("summary") or "No summary returned.")}'
                    f' <i>(language detected: {html.escape(op.get("language") or "unknown")}; tactics are verified quotes from your message)</i></div></div>',
                    unsafe_allow_html=True)
    elif op.get("status") not in ("disabled", None):
        st.caption(f"AI second opinion unavailable ({op.get('reason', op['status'])}). The rule-based result is unaffected.")

    st.markdown("##### Evidence")
    st.markdown('<div class="zt-legend">' + "".join(badge(k) for k in ("confirmed", "heuristic", "inconclusive", "ai")) + "</div>", unsafe_allow_html=True)
    inds = sorted(a["indicators"], key=lambda x: (-x["weight"], x["title"]))
    if not inds:
        st.info("No indicators were detected. That does not prove safety. See limitations below.")
    for i in inds:
        render_indicator(i)

    st.markdown("##### Recommended actions")
    for r in a["recommendations"]:
        st.markdown(f"- {r}")

    with st.expander("What this analysis cannot tell you"):
        for x in a["limitations"]:
            st.markdown(f"- {x}")
        st.markdown("**Checks performed:** " + "; ".join(a["checks_run"]))

    d1, d2, _ = st.columns([1, 1, 3])
    d1.download_button("⬇ Report (.md)", to_markdown(a), file_name="zerotrace_report.md", mime="text/markdown", key=f"md_{key}")
    d2.download_button("⬇ Report (.json)", to_json(a), file_name="zerotrace_report.json", mime="application/json", key=f"js_{key}")


def run(kind, raw, opinion=False):
    lim = st.session_state.limiter
    if not lim.allow():
        return {"ok": False, "error": f"Rate limit reached for this session. Try again in about {lim.retry_after()} seconds."}
    kw = dict(resolve_dns=use_dns, vt_key=VT_KEY if use_vt else None,
              ai_key=GEMINI_KEY if use_ai else None, ai_model=GEMINI_MODEL)
    if kind == "upi":
        return run_upi_check(raw, ai_key=kw["ai_key"], ai_model=kw["ai_model"])
    if kind == "message":
        return run_message_check(raw, opinion_key=GEMINI_KEY if opinion else None, **kw)
    return run_url_check(raw, **kw)


# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown("### 🛡️ ZeroTrace")
    st.caption("Settings")
    use_dns = st.toggle("DNS check (lookup only)", value=True, help="Resolves the domain name. ZeroTrace never connects to the site itself.")
    use_vt = st.toggle("VirusTotal lookup", value=False, disabled=not VT_KEY,
                       help="Sends the URL to VirusTotal to look up an existing report. Needs VT_API_KEY." if VT_KEY else "Not configured (optional).")
    use_ai = st.toggle("AI explanation (Gemini)", value=bool(GEMINI_KEY), disabled=not GEMINI_KEY,
                       help="Sends only finding titles + score to Gemini, never your message or URL." if GEMINI_KEY else "Not configured (optional).")
    if GEMINI_KEY and st.button("Test AI connection", key="test_ai"):
        res = check_connection(GEMINI_KEY)
        (st.success if res["ok"] else st.error)(res["message"])
    st.divider()
    st.markdown("**Privacy & safety**")
    st.markdown("- Links are never opened or fetched\n- Inputs are not stored or logged\n- AI explanation sees finding titles only; the optional AI second opinion sends your message text to Google Gemini only if you tick it\n- Optional services are off by default")
    st.divider()
    st.markdown("**Evidence legend**")
    for k in ("confirmed", "heuristic", "inconclusive", "ai"):
        st.markdown(badge(k), unsafe_allow_html=True)

# ---------------------------------------------------------------- header
st.markdown(
    '<div class="zt-hero"><h1>Zero<span>Trace</span> <small style="font-size:.9rem;color:#9fb3c8;font-weight:400">Digital Trust & Scam Assessment</small></h1>'
    "<p>Paste a suspicious link or message. ZeroTrace shows <b>what it found, how sure it is, and why</b> - "
    "separating confirmed intelligence from heuristics and unknowns. It never opens your link.</p></div>",
    unsafe_allow_html=True,
)

tab_url, tab_msg, tab_upi, tab_how = st.tabs(["🔗 Check a link", "✉️ Check a message", "💳 Check a UPI ID / pay link", "ℹ️ How it works"])

with tab_url:
    st.text_input("Suspicious URL", key="url_in", max_chars=MAX_URL_LEN, placeholder="https://example.com/login")
    cols = st.columns(len(SAMPLES_URL))
    for c, (name, val) in zip(cols, SAMPLES_URL.items()):
        c.button(name, key=f"su_{name}", on_click=_set, args=("url_in", val), use_container_width=True)
    if st.button("Analyse link", type="primary", key="go_url"):
        with st.spinner("Analysing (no connection is made to the link)..."):
            st.session_state.url_result = run("url", st.session_state.url_in)
    if "url_result" in st.session_state:
        render_result(st.session_state.url_result, "url")

with tab_msg:
    st.text_area("Suspicious SMS / email / chat message", key="msg_in", height=160, max_chars=MAX_MESSAGE_LEN,
                 placeholder="Paste the message here (English or Hinglish)...")
    sample_buttons(SAMPLES_MSG, "msg_in", "sm")
    use_opinion = False
    if GEMINI_KEY:
        use_opinion = st.checkbox("Add AI second opinion (Gemini). Sends this message's text to Google Gemini.", value=False, key="opinion_cb",
                                  help="Optional. The AI can only add risk signals, each backed by a quote verified to be in your message. It never lowers a score or calls anything safe.")
    if st.button("Analyse message", type="primary", key="go_msg"):
        with st.spinner("Analysing message and links..."):
            st.session_state.msg_result = run("message", st.session_state.msg_in, opinion=use_opinion)
    if "msg_result" in st.session_state:
        render_result(st.session_state.msg_result, "msg")

with tab_upi:
    st.text_input("UPI ID (name@bank) or upi://pay link", key="upi_in", max_chars=512, placeholder="name@bank  or  upi://pay?pa=...")
    sample_buttons(SAMPLES_UPI, "upi_in", "sp", per_row=3)
    if st.button("Analyse UPI ID / link", type="primary", key="go_upi"):
        with st.spinner("Analysing (offline, nothing is contacted)..."):
            st.session_state.upi_result = run("upi", st.session_state.upi_in)
    if "upi_result" in st.session_state:
        render_result(st.session_state.upi_result, "upi")

with tab_how:
    st.markdown(
        """
**Pipeline:** `input validation → static URL / language analysis → (optional) threat intelligence → transparent scoring → explanation → report`

**Why it is different from a generic URL scanner**
- **Evidence-labelled results.** Every finding is tagged *Confirmed threat intelligence*, *Heuristic*, *Inconclusive* or *AI interpretation*. The tool never says a link is "safe".
- **Built for Indian scam patterns.** KYC/PAN/Aadhaar lures, UPI and bank impersonation, "digital arrest", task-job scams, e-challan and courier pretexts, in English, Hinglish and Hindi (Devanagari).
- **UPI-aware.** Flags "enter your UPI PIN to receive money" and "approve the collect request" lures, and checks UPI IDs / `upi://pay` links for refund-desk names and pre-filled amounts. It cannot verify who owns a UPI ID: only your UPI app can show the registered name.
- **SSRF-safe by design.** Submitted URLs are never fetched. Only an optional DNS lookup is performed, and addresses resolving to private ranges are flagged.
- **AI only where it helps.** Scoring is rule-based and auditable. An optional LLM only rewrites existing findings in simple language, sees no raw input, and cannot change the score.
- **Privacy-first.** Nothing is stored. Third-party services are opt-in.

**Score → level:** 0-24 Low indicators · 25-54 Medium · 55-100 High. Signals combine with a noisy-OR rule so they reinforce each other but never exceed 100.
        """
    )
