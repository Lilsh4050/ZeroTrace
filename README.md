# 🛡️ ZeroTrace: Digital Trust & Scam Assessment

[![tests](https://github.com/Lilsh4050/ZeroTrace/actions/workflows/tests.yml/badge.svg)](https://github.com/Lilsh4050/ZeroTrace/actions/workflows/tests.yml) ![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.12-informational)

**BUILD 2036 Hackathon · Challenge: Digital Infrastructure · Team Zero-Trace (solo) · Team leader: Lilli Sharma**

ZeroTrace is an explainable **trust layer** for Indian digital payments and messaging. Give it a **link, an SMS / WhatsApp / email text, a UPI ID or a UPI QR image** and it tells you *what it found, how sure it is, and why*, in English, Hinglish or Hindi. It never opens your link, never says something is "safe", and every report can be **signed and verified**.

**Live demo:** https://zerotrace-xqutfshbvtsatygsdtnqek.streamlit.app/ (free tier: the first load after idle can take a minute)

![Result screenshot](docs/shot_url.png)

## At a glance

| | |
|---|---|
| Inputs | link · message · UPI ID / `upi://pay` link · QR image (auto-detected) |
| Output | 0-100 risk score, Low / Medium / High, every finding labelled *Confirmed / Heuristic / Inconclusive / AI*, plain-language actions (helpline 1930, cybercrime.gov.in) |
| Verification layers | rule engine · offline known-phishing feed (392k domains) · optional registry domain age (RDAP) · Google Safe Browsing · VirusTotal |
| Trust | Ed25519-signed reports with a public verify box and `/v1/verify` endpoint |
| Infrastructure | FastAPI service (OpenAPI), Dockerfile, stateless engine that needs no external service to run |
| Quality | 135 pytest tests, GitHub Actions CI, public-data evaluation with a held-out set, threat model |

## Why this exists

Phishing and "digital arrest"-style scams are a failure of **digital trust infrastructure**: citizens have no easy way to check whether a message or link claiming to be from a bank, UPI app or government body is genuine. Generic URL scanners return a verdict without showing evidence, ignore message language, and don't understand Indian scam patterns.

## What makes it different

| Idea | How ZeroTrace does it |
|---|---|
| **Evidence-labelled results** | Every finding is tagged *Confirmed threat intelligence*, *Heuristic*, *Inconclusive* or *AI interpretation*. A "Low" result is shown as *low-risk indicators, not a guarantee of safety*. |
| **India-focused patterns** | KYC / PAN / Aadhaar lures, UPI & bank impersonation, "digital arrest", task-job scams, e-challan & courier pretexts, in English, Hinglish ("khata band ho jayega") and Hindi (Devanagari). |
| **UPI-aware** | Flags "enter your UPI PIN to receive money" and "approve the collect request" lures; checks UPI IDs and `upi://pay` links for refund-desk names and pre-filled amounts. It cannot verify who owns a UPI ID, so it tells you to check the registered name in your UPI app. |
| **SSRF-safe by design** | Submitted URLs are **never fetched**. Only an optional DNS *lookup* is done; domains resolving to private/internal IPs are flagged and never sent to third parties. |
| **AI only where it adds value** | Scoring is deterministic and auditable. (1) *AI explanation*: rewrites existing findings in plain language and receives **finding titles only**. (2) *AI second opinion* (opt-in checkbox; **sends the message text to Google Gemini**): returns tactic labels from a fixed list, each backed by a quote that code verifies is really in your message. The AI can only **add** a small, capped amount of risk; it can never lower a score or call anything safe; unverifiable output is discarded. |
| **Privacy-first** | Nothing is stored or logged. VirusTotal and the AI second opinion are opt-in; nothing is sent to a third party unless you enable it. |

## Features

- **Link check**: validation, IP / obfuscated-IP hosts, `@` credential trick, punycode / homograph domains, brand impersonation, typosquatting (leet and edit distance), suspicious TLDs, free-hosting and hacked-CMS paths, shorteners (marked *inconclusive*), embedded redirects, risky downloads (`.apk`), DNS resolution to internal addresses, and a match against an offline known-phishing feed.
- **Message check**: 17 social-engineering rule families (English, Hinglish, Hindi), links and UPI IDs extracted and analysed individually, signals highlighted inline (HTML-escaped).
- **UPI check**: UPI-PIN and collect-request lures, refund / support-desk names, pre-filled amounts, unverified payee names. A UPI ID carries no verified identity, and the tool says so.
- **QR scan**: decode a UPI / link QR from an image and analyse its payload.
- **Risk engine**: transparent noisy-OR score 0-100 → Low (0-24) / Medium (25-54) / High (55-100).
- **Explanations**: rule-based plain-language summary (always) + optional AI interpretation (Gemini, finding titles only).
- **Reports**: Markdown and JSON export, Ed25519-signed.
- **Optional intelligence** (all opt-in, fail-soft): VirusTotal lookup, Google Safe Browsing, RDAP domain age.

## Architecture

![Architecture](docs/architecture.png)

![Process flow](docs/process_flow.png)

```
app.py                      Streamlit UI (one smart input, scenarios, QR upload, verify box)
service/api_server.py       FastAPI HTTP service: /v1/check, /v1/verify, /v1/public-key, /v1/feed-info
modules/
  detect.py                 link | UPI | message auto-detection
  pipeline.py               orchestrates one analysis
  url_analyzer.py           static URL heuristics + DNS lookup (no fetch)
  message_analyzer.py       social-engineering rules (EN / Hinglish / Hindi) + link extraction
  upi_analyzer.py           UPI ID and upi:// link heuristics
  qr.py                     QR decoding (OpenCV, in memory)
  blocklist.py              offline known-phishing domain feed lookup
  reputation.py             optional RDAP domain age + Google Safe Browsing
  threat_intel.py           optional VirusTotal lookup
  risk_engine.py            scoring, levels, recommendations
  ai_explainer.py           rule-based + optional Gemini explanation
  ai_second_opinion.py      opt-in, quote-verified AI tactic labels (can only add capped risk)
  gemini_client.py          defensive Gemini REST client, model fallback, diagnostics
  signing.py                Ed25519 report attestation and verification
  report_generator.py       Markdown / JSON export
  api.py                    Python Trust-Check API
utils/                      validators (SSRF guard), helpers (indicators, rate limiter)
data/                       phishing-domain snapshot (dated)
eval/                       public-data evaluation, load test
tests/                      135 pytest tests
docs/                       API, self-hosting, threat model, diagrams, screenshots
```

## Run locally

```bash
git clone https://github.com/Lilsh4050/ZeroTrace.git zerotrace && cd zerotrace
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py                                    # web UI at http://localhost:8501
# optional HTTP API:
pip install -r requirements-api.txt && uvicorn service.api_server:app --port 8000
```

**No API keys are required.** Optional keys (copy `.env.example` → `.env`, or use Streamlit secrets):

| Variable | Enables |
|---|---|
| `GEMINI_API_KEY` (+ optional `GEMINI_MODEL`) | AI explanation + AI second opinion (model auto-falls back) |
| `VT_API_KEY` | VirusTotal lookup toggle (free Public API: 4 req/min, 500/day, non-commercial) |
| `SB_API_KEY` | Google Safe Browsing toggle |
| `ZT_SIGNING_KEY` | Deployment signing key (base64 of 32 random bytes); a public demo key is used without it |

## Tests

```bash
python -m pytest -q
```

135 tests cover validators, URL heuristics (valid / invalid / suspicious / SSRF cases), message rules (normal, scam, Hinglish, Hindi/Devanagari, genuine OTP SMS and warning messages), UPI IDs and payment links, scoring, report export, mocked API failures (timeouts, 401/429/500, malformed JSON, unsafe or invented AI output, prompt-injection text, model fallback), and headless UI flows including the rate limiter. The suite uses injected DNS resolvers and mocked HTTP, so it needs no network except one local-resolver test.

## Deploy (Streamlit Community Cloud, free)

1. Push this repo to GitHub (public).
2. Go to https://share.streamlit.io → **New app** → repo, branch `main`, main file `app.py`.
3. (Optional) **Advanced settings → Secrets**: `GEMINI_API_KEY`, `VT_API_KEY`, `SB_API_KEY`, `ZT_SIGNING_KEY`.
4. Deploy. After a push, use **Manage app → Reboot app** so new modules load. Never commit keys; `.gitignore` excludes `.env` and `secrets.toml`.

For self-hosting see [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Security considerations

- URLs are validated (scheme allow-list http/https, length, control characters, host syntax, IDNA) and **never requested**.
- Raw/obfuscated IPs (decimal, hex, octal) and private/loopback/link-local/cloud-metadata ranges are detected; such URLs are never sent to external services.
- All user text is HTML-escaped before display; downloads are generated server-side.
- Keys are read from environment / Streamlit secrets only, never logged or rendered.
- All external calls have timeouts and degrade gracefully; analysis works with every external service off.
- Per-session rate limiting (15 analyses / 10 min).

## Trust-Check API (embed ZeroTrace in other apps)

An HTTP service (`service/api_server.py`, FastAPI, OpenAPI at `/docs`) and a Python function are both available. Full guide with a curl example: [docs/API.md](docs/API.md).
```python
from modules.api import trust_check
r = trust_check("upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999")
print(r["detected_kind"], r["risk"]["level"], r["risk"]["score"])   # upi High 58
```
Returns the full JSON evidence report. Kind is auto-detected; DNS, VirusTotal and Gemini are opt-in arguments. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for security design and limits.

## Signed, verifiable reports

Every report carries an **Ed25519 attestation** over its decision-relevant core: SHA-256 of the input (the raw input is not in the signature), score, level, indicator ids / weights / evidence classes, feed snapshot date and issue time. Anyone can paste the JSON export into the app's *Verify a report* box or POST it to `/v1/verify` and learn whether it is unchanged and from this issuer. Set `ZT_SIGNING_KEY` (base64 of 32 random bytes: `python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"`) in the deployment secrets; without it a public **demo key** is used and the attestation says `demo`. A valid signature proves origin and integrity, **not** that the verdict is correct.

## QR scan

Upload a screenshot or photo of a QR code: it is decoded in memory (OpenCV, no network, nothing stored) and the text inside - a `upi://pay` link or a URL - goes through the same checks. Sample codes: `docs/demo_qr_upi_refund_trap.png`, `docs/demo_qr_fake_kyc_link.png` (made-up demo payloads, not real payees).

## Known-phishing feed (offline)

`data/phishing_domains.txt.gz` is a dated snapshot (392k domains) of the public Phishing.Database ACTIVE-domain feed. ZeroTrace matches the link's host (and its parent domains) locally - no network call, nothing about the link leaves the server. A match is labelled *Confirmed threat intelligence*. Shared platforms (weebly, blogspot, github.io ...) are never blocked wholesale, and entries that appear in the OpenDNS top-10k were removed from the snapshot (0.1% of top-10k sites matched before cleaning). Limits: snapshots go stale and cannot know about brand-new campaigns. The evaluation below deliberately **disables** this feed, because the test set is drawn from the same source - the reported recall is the heuristic engine alone.

## Optional registry and reputation checks (opt-in)

Beyond the link's shape, ZeroTrace can ask outside sources, never by opening the link: **domain age** from the domain registry (RDAP via rdap.org; only the domain name is sent) and **Google Safe Browsing** (needs `SB_API_KEY`, free for non-commercial use; the URL is sent to Google). Young domains add risk by age bucket (<7, <30, <90 days); an old domain adds nothing and is labelled inconclusive, since compromised old domains are common. Lookups fail soft: an outage never changes the score. Covered by mocked tests; internal/private addresses are never sent out.

## Self-hosting and scale

See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md): runs fully offline (Dockerfile provided, not built in the authoring sandbox), measured ~120 req/s on 2 vCPUs with signed responses, and what production would still need.

## Evaluation on public data
See [`eval/README.md`](eval/README.md). On a held-out sample (2,000 live phishing links from Phishing.Database vs 2,000 top-site homepages), the
offline URL heuristics flag 14.8% of phishing at Medium/High and 1.5% of benign homepages. Honest reading: URL text alone misses most
modern phishing, so ZeroTrace never calls a Low result "safe" and layers message, UPI, threat-intel and AI context on top.

## Known limitations (honest list)

- **Heuristics can be wrong**: false positives (legitimate sites with risky-looking patterns) and false negatives (new or well-crafted attacks). On live phishing, URL text alone flags only ~15% (see evaluation).
- The link is never opened, so page content, final redirect destination and file contents are **unknown** (shortener targets are not expanded).
- The offline phishing feed is a dated snapshot: it goes stale and cannot know about brand-new campaigns.
- Official-domain list for brand checks is small; registered-domain logic is approximate (no full Public Suffix List).
- UPI analysis is static: a UPI ID or link carries no verified identity, and the payee name inside a link is unverified.
- Message rules are keyword / regex based and do not understand context beyond simple negation guards.
- Rate limiting is per browser session; a production system needs a gateway-level limiter, authentication and quotas.
- Report signing proves origin and integrity, **not** correctness. Without `ZT_SIGNING_KEY` a public demo key is used and the attestation says so.
- VirusTotal, Gemini and RDAP were verified live on the deployed app; Google Safe Browsing is covered by mocked tests only. The Dockerfile was not built in the authoring sandbox. Load numbers come from one 2-vCPU machine.
- No user study or pilot with a bank / UPI app has been done.

## Roadmap

Browser extension and WhatsApp / Telegram bot front-ends · UPI-ID / phone-number reputation via public reporting APIs · community-reported indicator feed with scheduled refresh · managed signing keys (KMS / HSM) · more languages (Tamil, Bengali, Marathi...) · sandboxed URL detonation behind an isolated worker.

## Licence

MIT, see [LICENSE](LICENSE).
