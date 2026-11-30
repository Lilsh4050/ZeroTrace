"""ZeroTrace - digital trust & scam assessment (Streamlit UI)."""
from __future__ import annotations

import html

import streamlit as st

from modules.detect import detect_kind
from modules.qr import decode_qr
from modules.signing import attach as attest, verify_attestation
from modules.gemini_client import check_connection
from modules.pipeline import run_message_check, run_upi_check, run_url_check
from modules.report_generator import to_json, to_markdown
from utils.helpers import EVIDENCE_LABELS, RateLimiter, get_secret, highlight_html
from utils.validators import MAX_MESSAGE_LEN

st.set_page_config(page_title="ZeroTrace | Digital Trust Check", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="collapsed")

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stApp, button, textarea, input {font-family:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif !important}
#MainMenu, footer, [data-testid="stDecoration"], [data-testid="stToolbarActions"], [data-testid="stMainMenu"], [data-testid="stAppDeployButton"] {display:none !important}
[data-testid="stToolbar"] {display:flex !important; visibility:visible !important}
header[data-testid="stHeader"] {background:transparent !important; height:2.5rem}
[data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] {display:flex !important; visibility:visible !important; color:#9fb4d6 !important}
.stApp{background:radial-gradient(1100px 520px at 12% -8%,#10304f 0%,rgba(11,18,32,0) 60%),radial-gradient(900px 480px at 100% 0%,#0d2a3a 0%,rgba(11,18,32,0) 55%),#0a0f1c}
.block-container{padding-top:1.1rem;max-width:1120px}
/* nav */
.zt-nav{display:flex;align-items:center;justify-content:space-between;padding:.4rem 0 1.1rem}
.zt-logo{display:flex;align-items:center;gap:.6rem;font-weight:800;font-size:1.25rem;letter-spacing:.2px}
.zt-logo i{display:inline-flex;width:34px;height:34px;border-radius:10px;align-items:center;justify-content:center;background:linear-gradient(135deg,#22d3ee,#3b82f6);font-style:normal;font-size:1.05rem;box-shadow:0 6px 22px #22d3ee40}
.zt-logo b{color:#22d3ee;font-weight:800}
.zt-pill{font-size:.74rem;color:#9fb3c8;border:1px solid #243752;border-radius:999px;padding:.28rem .75rem;background:#0f1a2c}
/* hero */
.zt-hero h1{font-size:3rem;line-height:1.06;margin:.2rem 0 .7rem;font-weight:800;letter-spacing:-.8px}
.zt-hero h1 span{background:linear-gradient(90deg,#22d3ee,#60a5fa);-webkit-background-clip:text;background-clip:text;color:transparent}
.zt-hero p{color:#a9bbd0;font-size:1.08rem;max-width:760px;margin:0 0 1.2rem}
.zt-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:.8rem;margin:0 0 1.4rem}
.zt-stat{background:linear-gradient(180deg,#111c30,#0e1728);border:1px solid #1f3151;border-radius:14px;padding:.85rem 1rem}
.zt-stat b{display:block;font-size:1.55rem;font-weight:800;color:#e8f1fb}
.zt-stat span{font-size:.8rem;color:#8da2bb}
.zt-stat em{display:block;font-style:normal;font-size:.68rem;color:#5f7691;margin-top:.15rem}
/* input card */
.zt-label{font-size:.78rem;font-weight:700;letter-spacing:1.2px;color:#7f93ab;text-transform:uppercase;margin:.2rem 0 .4rem}
div[data-testid="stTextArea"] textarea{background:#0c1424 !important;border:1.5px solid #263a5c !important;border-radius:14px !important;font-size:1rem !important;padding:1rem !important}
div[data-testid="stTextArea"] textarea:focus{border-color:#22d3ee !important;box-shadow:0 0 0 3px #22d3ee22 !important}
.stButton>button{border-radius:11px;border:1px solid #27406a;background:#0f1a2e;color:#cfe0f3;font-weight:600;transition:all .15s}
.stButton>button:hover{border-color:#22d3ee;color:#fff;transform:translateY(-1px)}
.stButton>button[kind="primary"]{background:linear-gradient(90deg,#06b6d4,#3b82f6);border:0;color:#04121f;font-weight:800;padding:.6rem 1.6rem;box-shadow:0 8px 24px #06b6d440}
.zt-detect{display:inline-block;font-size:.76rem;font-weight:700;color:#67e8f9;background:#0b2a3a;border:1px solid #15506a;border-radius:999px;padding:.2rem .7rem;margin:.1rem 0 .5rem}
.zt-trust{display:flex;gap:1.1rem;flex-wrap:wrap;color:#7f93ab;font-size:.8rem;margin:.6rem 0 1.2rem}
.zt-trust span::before{content:"●";color:#22d3ee;margin-right:.35rem;font-size:.6rem;vertical-align:middle}
/* verdict */
.zt-verdict{display:grid;grid-template-columns:230px 1fr;gap:1.4rem;align-items:center;border-radius:18px;padding:1.3rem 1.5rem;border:1px solid;margin:.4rem 0 1rem}
.zt-ring{position:relative;width:190px;height:190px}
.zt-ring svg{transform:rotate(-90deg)}
.zt-ring .zt-num{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.zt-ring .zt-num b{font-size:3.1rem;font-weight:800;line-height:1}
.zt-ring .zt-num small{font-size:.8rem;opacity:.7;letter-spacing:.5px}
.zt-v-title{font-size:1.5rem;font-weight:800;margin:0 0 .3rem}
.zt-v-sub{opacity:.92;margin:0 0 .8rem}
.zt-chips span{display:inline-block;font-size:.8rem;font-weight:600;border-radius:999px;padding:.25rem .7rem;margin:0 .35rem .35rem 0;background:#ffffff14;border:1px solid #ffffff1f}
.zt-low{background:linear-gradient(135deg,#07281c,#0a1d1a);border-color:#16a34a;color:#9ff0c0}.zt-low .zt-v-title{color:#c8f9dd}
.zt-medium{background:linear-gradient(135deg,#2c200a,#1d1709);border-color:#f59e0b;color:#fde19a}.zt-medium .zt-v-title{color:#fff0c4}
.zt-high{background:linear-gradient(135deg,#34101a,#1e0c13);border-color:#ef4444;color:#fbb4b4}.zt-high .zt-v-title{color:#ffe0e0}
.zt-action{background:#0f1a2e;border:1px solid #223656;border-radius:16px;padding:1rem 1.2rem;margin-bottom:1rem}
.zt-action h4{margin:.1rem 0 .5rem;font-size:1rem}
.zt-action li{margin:.2rem 0;color:#cbd9ea;font-size:.93rem}
.zt-help{display:inline-block;margin-top:.5rem;font-weight:800;color:#04121f;background:#fbbf24;border-radius:10px;padding:.35rem .8rem;font-size:.85rem}
/* evidence */
.zt-badge{display:inline-block;font-size:.7rem;font-weight:700;padding:.12rem .55rem;border-radius:999px;margin-right:.5rem;vertical-align:middle;letter-spacing:.2px}
.zt-b-confirmed{background:#7f1d1d;color:#fecaca}.zt-b-heuristic{background:#78350f;color:#fde68a}
.zt-b-inconclusive{background:#374151;color:#e5e7eb}.zt-b-ai{background:#312e81;color:#c7d2fe}
.zt-card{background:#0f1a2e;border:1px solid #223656;border-left:4px solid #3b82f6;border-radius:12px;padding:.75rem 1rem;margin:.5rem 0}
.zt-card.c-confirmed{border-left-color:#ef4444}.zt-card.c-heuristic{border-left-color:#f59e0b}.zt-card.c-inconclusive{border-left-color:#6b7280}.zt-card.c-ai{border-left-color:#818cf8}
.zt-card .zt-t{font-weight:700}.zt-card .zt-d{color:#aebfd3;margin-top:.3rem;font-size:.92rem}
.zt-card .zt-w{float:right;color:#7f93ab;font-size:.8rem;font-weight:700}
mark.zt-mark{background:#f59e0b44;color:#fff;border-radius:4px;padding:0 3px;border-bottom:2px solid #f59e0b}
.zt-msgbox{background:#0c1424;border:1px solid #223656;border-radius:12px;padding:1rem;line-height:1.75}
/* how it works */
.zt-sec{font-size:1.5rem;font-weight:800;margin:2.2rem 0 .3rem;letter-spacing:-.3px}
.zt-sub{color:#8da2bb;margin:0 0 1rem}
.zt-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:.9rem}
.zt-feat{background:linear-gradient(180deg,#111c30,#0d1626);border:1px solid #1f3151;border-radius:16px;padding:1.05rem 1.15rem}
.zt-feat .zt-ic{font-size:1.4rem}.zt-feat h4{margin:.4rem 0 .3rem;font-size:1.02rem}.zt-feat p{margin:0;color:#9db0c6;font-size:.9rem}
.zt-foot{margin:2.4rem 0 .6rem;padding-top:1rem;border-top:1px solid #1b2a45;color:#6a7f99;font-size:.78rem;text-align:center}
[data-testid="stSidebar"]{background:#0b1322;border-right:1px solid #1b2a45}
button[data-baseweb="tab"]{font-weight:700}
@media(max-width:820px){.zt-verdict,.zt-grid{grid-template-columns:1fr}.zt-hero h1{font-size:2.1rem}}
@media(max-width:640px){
 .zt-stats{grid-template-columns:repeat(3,1fr);gap:.4rem}
 .zt-stat{padding:.5rem .55rem}.zt-stat b{font-size:1.05rem}.zt-stat span{font-size:.62rem;line-height:1.2;display:block}.zt-stat em{display:none}
 .zt-nav .zt-pill,.zt-nav [class*="pill"]{display:none}
 [data-testid="stHorizontalBlock"]:has(.stButton){flex-wrap:wrap !important;gap:.4rem !important}
 [data-testid="stHorizontalBlock"]:has(.stButton)>[data-testid="stColumn"]{min-width:calc(50% - .4rem) !important;flex:0 0 calc(50% - .4rem) !important}
 .block-container{padding-left:1rem;padding-right:1rem}
}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------- state & config
if "limiter" not in st.session_state:
    st.session_state.limiter = RateLimiter(max_calls=15, window_seconds=600)

VT_KEY = get_secret("VT_API_KEY")
SB_KEY = get_secret("SB_API_KEY")
GEMINI_KEY = get_secret("GEMINI_API_KEY")
GEMINI_MODEL = get_secret("GEMINI_MODEL") or "gemini-2.5-flash"

SCENARIOS = {
    "🚔 Digital arrest call": "This is CBI. A parcel with narcotics is linked to your Aadhaar. Digital arrest warrant issued. Join video call now and pay Rs 50000 to clear the case.",
    "💳 UPI refund trap": "upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999&cu=INR",
    "🏦 Fake bank KYC link": "http://sbi-kyc-update.verify-secure.top/login",
    "📱 Hindi scam SMS": "आपका खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें और ओटीपी शेयर करें। डिजिटल अरेस्ट से बचने के लिए अभी कॉल करें।",
    "💬 Task-job scam": "Part-time work from home! Earn Rs 5000 per day by liking YouTube videos. Join our Telegram group, WhatsApp HR +91 98xxxxxx12.",
    "✅ Genuine bank OTP": "Your OTP is 482913 for your transaction of Rs 1,250. Do not share it with anyone. - HDFC Bank",
}
KIND_LABEL = {"url": "Link", "message": "Message", "upi": "UPI ID / payment link"}
LEVEL_VERDICT = {
    "High": ("Do not proceed", "Strong signs of a scam or phishing attempt."),
    "Medium": ("Be careful: verify first", "Some warning signs were found. Confirm through an official channel."),
    "Low": ("No strong warning signs found", "This is NOT a guarantee of safety. Verify unexpected requests anyway."),
}


def _set(key, value):
    st.session_state[key] = value


# ---------------------------------------------------------------- rendering
def badge(evidence: str) -> str:
    return f'<span class="zt-badge zt-b-{evidence}">{html.escape(EVIDENCE_LABELS[evidence])}</span>'


def render_verdict(a):
    risk = a["risk"]
    lvl, score = risk["level"], int(risk["score"])
    title, sub = LEVEL_VERDICT[lvl]
    colour = {"Low": "#22c55e", "Medium": "#f59e0b", "High": "#ef4444"}[lvl]
    circ = 2 * 3.14159 * 80
    dash = circ * score / 100
    top = sorted(a["indicators"], key=lambda x: -x["weight"])[:4]
    chips = "".join(f"<span>{html.escape(i['title'])}</span>" for i in top) or "<span>No indicators fired</span>"
    cap = "LOW-RISK INDICATORS" if lvl == "Low" else f"{lvl.upper()} RISK"
    st.markdown(
        f'<div class="zt-verdict zt-{lvl.lower()}">'
        f'<div class="zt-ring"><svg width="190" height="190" viewBox="0 0 190 190"><circle cx="95" cy="95" r="80" fill="none" stroke="#ffffff1c" stroke-width="14"/>'
        f'<circle cx="95" cy="95" r="80" fill="none" stroke="{colour}" stroke-width="14" stroke-linecap="round" stroke-dasharray="{dash:.1f} {circ:.1f}"/></svg>'
        f'<div class="zt-num"><b>{score}</b><small>OUT OF 100</small></div></div>'
        f'<div><div style="font-size:.78rem;font-weight:800;letter-spacing:1.6px;opacity:.85">{cap}</div>'
        f'<p class="zt-v-title">{html.escape(title)}</p><p class="zt-v-sub">{html.escape(sub)}</p>'
        f'<div class="zt-chips">{chips}</div></div></div>',
        unsafe_allow_html=True,
    )


def render_indicator(i):
    subj = f' <small>({html.escape(i["subject"][:60])})</small>' if i.get("subject") else ""
    st.markdown(
        f'<div class="zt-card c-{i["evidence"]}"><span class="zt-w">+{i["weight"]}</span>{badge(i["evidence"])}'
        f'<span class="zt-t">{html.escape(i["title"])}</span>{subj}'
        f'<div class="zt-d">{html.escape(i["detail"])}</div></div>',
        unsafe_allow_html=True,
    )


def render_result(a, key):
    if not a.get("ok"):
        st.error(a.get("error", "Could not analyse this input."))
        return
    render_verdict(a)
    left, right = st.columns([1.45, 1])
    with right:
        recs = "".join(f"<li>{html.escape(r)}</li>" for r in a["recommendations"][:5])
        helpline = '<div class="zt-help">☎ Lost money? Call 1930 · cybercrime.gov.in</div>' if a["risk"]["level"] != "Low" else ""
        st.markdown(f'<div class="zt-action"><h4>What to do now</h4><ul style="padding-left:1.1rem;margin:0">{recs}</ul>{helpline}</div>',
                    unsafe_allow_html=True)
    with left:
        st.markdown("##### Why this score")
        st.markdown(a["explanation"])
        ai = a.get("ai", {})
        if ai.get("status") == "ok":
            st.markdown(f'<div class="zt-card c-ai">{badge("ai")}<span class="zt-t">AI explanation</span><div class="zt-d">{html.escape(ai["text"])}</div>'
                        f'<div class="zt-d"><i>Written from the findings only. It does not change the score.</i></div></div>', unsafe_allow_html=True)
        elif ai.get("status") not in ("disabled", None):
            st.caption(f"AI explanation unavailable ({ai.get('reason', ai['status'])}). The rule-based explanation above is unaffected.")
        op = a.get("ai_opinion", {})
        if op.get("status") == "ok":
            st.markdown(f'<div class="zt-card c-ai">{badge("ai")}<span class="zt-t">AI second opinion</span>'
                        f'<div class="zt-d">{html.escape(op.get("summary") or "No summary returned.")}'
                        f' <i>(language: {html.escape(op.get("language") or "unknown")}; each tactic is a verified quote from your message)</i></div></div>',
                        unsafe_allow_html=True)
        elif op.get("status") not in ("disabled", None):
            st.caption(f"AI second opinion unavailable ({op.get('reason', op['status'])}). The rule-based result is unaffected.")

    t_ev, t_in, t_lim, t_rep = st.tabs(["🔎 Evidence", "📄 What we analysed", "⚠️ Limits & checks", "⬇️ Report"])
    with t_ev:
        st.markdown('<div>' + "".join(badge(k) for k in ("confirmed", "heuristic", "inconclusive", "ai")) + "</div>", unsafe_allow_html=True)
        inds = sorted(a["indicators"], key=lambda x: (-x["weight"], x["title"]))
        if not inds:
            st.info("No indicators were detected. That does not prove safety. See 'Limits & checks'.")
        for i in inds:
            render_indicator(i)
    with t_in:
        if a["kind"] == "message":
            st.markdown(f'<div class="zt-msgbox">{highlight_html(a["input"], a["spans"])}</div>', unsafe_allow_html=True)
            st.caption("Hover over a highlight to see why it was flagged. Links are shown as text and never opened.")
        elif a["kind"] == "upi":
            d = a["details"]
            st.code("\n".join(f"{k}: {v}" for k, v in d.items() if v not in ("", None)), language="text")
            st.caption("The payee name inside a UPI link is typed by whoever created it and is not verified. Check the registered name your own UPI app shows before paying.")
        else:
            u = a["url_results"][0]
            c1, c2, c3 = st.columns(3)
            c1.metric("Registered domain", u["registered_domain"])
            c2.metric("Protocol", u["scheme"].upper())
            c3.metric("DNS", {"ok": "Resolves", "nxdomain": "No record", "skipped": "Skipped", "ip_literal": "IP literal"}.get(u["dns"]["status"], "Unknown"))
    with t_lim:
        for x in a["limitations"]:
            st.markdown(f"- {x}")
        st.markdown("**Checks performed:** " + "; ".join(a["checks_run"]))
    with t_rep:
        st.caption("Shareable evidence report. Contains the input you analysed; nothing is stored on our side.")
        d1, d2, _ = st.columns([1, 1, 2])
        d1.download_button("Markdown (.md)", to_markdown(a), file_name="zerotrace_report.md", mime="text/markdown", key=f"md_{key}", use_container_width=True)
        d2.download_button("JSON (.json)", to_json(a), file_name="zerotrace_report.json", mime="application/json", key=f"js_{key}", use_container_width=True)
        if a.get("attestation"):
            att = a["attestation"]
            st.caption(f"Signed report: {att['algorithm']}, key {att['key_id']} ({att['payload'].get('key_class')} key). "
                       "The JSON export carries the signature so anyone can check it was not edited.")


def run(kind, raw, opinion=False):
    lim = st.session_state.limiter
    if not lim.allow():
        return {"ok": False, "error": f"Rate limit reached for this session. Try again in about {lim.retry_after()} seconds."}
    kw = dict(resolve_dns=use_dns, vt_key=VT_KEY if use_vt else None, sb_key=SB_KEY if use_sb else None, rdap=use_rdap,
              ai_key=GEMINI_KEY if use_ai else None, ai_model=GEMINI_MODEL)
    if kind == "upi":
        return attest(run_upi_check(raw, ai_key=kw["ai_key"], ai_model=kw["ai_model"]))
    if kind == "message":
        return attest(run_message_check(raw, opinion_key=GEMINI_KEY if opinion else None, **kw))
    return attest(run_url_check(raw, **kw))


# ---------------------------------------------------------------- sidebar (settings)
with st.sidebar:
    st.markdown("### 🛡️ ZeroTrace")
    st.caption("Settings")
    use_dns = st.toggle("DNS check (lookup only)", value=True, help="Resolves the domain name. ZeroTrace never connects to the site itself.")
    use_vt = st.toggle("VirusTotal lookup", value=False, disabled=not VT_KEY,
                       help="Sends the URL to VirusTotal to look up an existing report. Needs VT_API_KEY." if VT_KEY else "Not configured (optional).")
    use_rdap = st.toggle("Domain age (RDAP registry)", value=False,
                         help="Asks the domain registry when the domain was registered. Sends only the domain name to rdap.org; the link is never opened.")
    use_sb = st.toggle("Google Safe Browsing", value=False, disabled=not SB_KEY,
                       help="Sends the URL to Google Safe Browsing to look up known threats. Needs SB_API_KEY." if SB_KEY else "Not configured (optional).")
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

# ---------------------------------------------------------------- page
st.markdown(
    '<div class="zt-nav"><div class="zt-logo"><i>🛡</i><span>Zero<b>Trace</b></span></div>'
    '<div class="zt-pill">Digital Infrastructure · BUILD 2036 · Team Zero-Trace</div></div>'
    '<div class="zt-hero"><h1>Know before you click.<br><span>Know before you pay.</span></h1>'
    "<p>Paste a link, an SMS / WhatsApp message or a UPI ID. ZeroTrace tells you <b>what looks wrong, how sure it is, and what to do next</b>, "
    "in English, Hinglish or Hindi, without ever opening the link.</p></div>"
    '<div class="zt-stats">'
    '<div class="zt-stat"><b>₹22,495 cr</b><span>reported cyber-fraud losses in India, 2025</span><em>MHA data via ThePrint</em></div>'
    '<div class="zt-stat"><b>1.2 lakh+</b><span>"digital arrest" cases reported in 2024</span><em>MHA to Parliament via Scroll</em></div>'
    '<div class="zt-stat"><b>51%</b><span>of UPI-fraud victims never report it</span><em>LocalCircles survey</em></div></div>',
    unsafe_allow_html=True,
)

st.markdown('<div class="zt-label">Trust check</div>', unsafe_allow_html=True)
st.text_area("Paste a link, message or UPI ID", key="q_in", height=120, max_chars=MAX_MESSAGE_LEN, label_visibility="collapsed",
             placeholder="Paste here: a link, an SMS / WhatsApp / email text, or a UPI ID / upi://pay link...")
def _on_qr():
    f = st.session_state.get("qr_up")
    if f is None:
        return
    payload, err = decode_qr(f.getvalue())
    if payload:
        st.session_state["q_in"] = payload
        st.session_state["qr_msg"] = ("ok", "QR decoded. The text inside it is in the box above; nothing was opened.")
    else:
        st.session_state["qr_msg"] = ("err", err)


with st.expander("Scan a QR code (UPI / payment / link) from an image"):
    st.file_uploader("QR image", type=["png", "jpg", "jpeg"], key="qr_up", on_change=_on_qr, label_visibility="collapsed",
                     help="The image is decoded in memory and not stored. Only the text inside the QR is analysed.")
    _m = st.session_state.get("qr_msg")
    if _m:
        (st.success if _m[0] == "ok" else st.warning)(_m[1])
kind = detect_kind(st.session_state.get("q_in", ""))
if (st.session_state.get("q_in") or "").strip():
    st.markdown(f'<span class="zt-detect">Detected: {KIND_LABEL[kind]}</span>', unsafe_allow_html=True)

st.markdown('<div class="zt-label" style="margin-top:.6rem">Try a real scam pattern</div>', unsafe_allow_html=True)
names = list(SCENARIOS)
for row in (names[:3], names[3:]):
    for c, n in zip(st.columns(3), row):
        c.button(n, key=f"sc_{n}", on_click=_set, args=("q_in", SCENARIOS[n]), use_container_width=True)

use_opinion = False
if GEMINI_KEY:
    use_opinion = st.checkbox("Add AI second opinion (Gemini). Sends this message's text to Google Gemini.", value=False, key="opinion_cb",
                              help="Optional. Applies to messages. The AI can only add risk signals, each backed by a quote verified to be in your message. It never lowers a score or calls anything safe.")
go = st.button("Run trust check", type="primary", key="go")
st.markdown('<div class="zt-trust"><span>Links are never opened</span><span>Nothing is stored</span><span>Every finding is evidence-labelled</span><span>Never says "safe"</span></div>',
            unsafe_allow_html=True)

if go:
    with st.spinner("Analysing (no connection is made to the link)..."):
        st.session_state.result = run(kind, st.session_state.get("q_in", ""), opinion=use_opinion and kind == "message")
if "result" in st.session_state:
    render_result(st.session_state.result, "main")

# ---------------------------------------------------------------- verify a report
with st.expander("Verify a ZeroTrace report (check it was not edited)"):
    st.caption("Paste the JSON export of a report. We check its Ed25519 signature against this deployment's key. "
               "A valid signature proves who issued the report and that it is unchanged - not that its verdict is right.")
    _vj = st.text_area("Report JSON", key="vf_in", height=110, label_visibility="collapsed", placeholder="Paste a ZeroTrace JSON report here")
    if st.button("Verify report", key="vf_go"):
        try:
            _env = __import__("json").loads(_vj).get("attestation")
            _res = verify_attestation(_env) if _env else {"valid": False, "reason": "No attestation found in this JSON."}
        except Exception:
            _res = {"valid": False, "reason": "That is not valid JSON."}
        (st.success if _res["valid"] else st.error)(
            ("Valid: " if _res["valid"] else "Not valid: ") + _res["reason"]
            + (f" (issued {_res.get('issued_at')}, {_res.get('level')} {_res.get('score')}/100, {_res.get('key_class')} key)" if _res["valid"] else ""))

# ---------------------------------------------------------------- how it works
st.markdown('<div class="zt-sec">How ZeroTrace works</div><div class="zt-sub">Transparent by design: rules decide the score, AI only explains.</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="zt-grid">'
    '<div class="zt-feat"><div class="zt-ic">🔎</div><h4>Evidence, not a bare verdict</h4><p>Every finding is tagged confirmed intelligence, heuristic, inconclusive or AI interpretation, so you see how certain each claim is.</p></div>'
    '<div class="zt-feat"><div class="zt-ic">🗣️</div><h4>Built for Indian scams</h4><p>KYC, UPI, "digital arrest", task-job and courier scams in English, Hinglish and Hindi, including UPI-PIN and collect-request lures.</p></div>'
    '<div class="zt-feat"><div class="zt-ic">🔒</div><h4>SSRF-safe and private</h4><p>Links are never fetched, private addresses are flagged, and nothing is stored. Third-party services are opt-in.</p></div>'
    '<div class="zt-feat"><div class="zt-ic">🧮</div><h4>Auditable scoring</h4><p>A transparent 0-100 noisy-OR score. Low, Medium and High bands. Low never means "safe".</p></div>'
    '<div class="zt-feat"><div class="zt-ic">🤖</div><h4>AI with guardrails</h4><p>Gemini explains findings (titles only). The opt-in second opinion can only add capped risk backed by quotes verified in your message.</p></div>'
    '<div class="zt-feat"><div class="zt-ic">📄</div><h4>Shareable reports</h4><p>Export a Markdown or JSON report to share with a bank, a family member or the cybercrime portal.</p></div></div>'
    '<div class="zt-foot">ZeroTrace · open source · 135 automated tests · heuristics can be wrong: verify with your bank or call 1930 if money is at risk.</div>',
    unsafe_allow_html=True,
)
