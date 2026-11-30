# ZeroTrace Trust-Check API

ZeroTrace's engine is a library first and a UI second. `service/api_server.py` exposes it as a small HTTP service (FastAPI, OpenAPI docs at `/docs`) so a bank app, a messaging client or a browser extension can ask: *"how risky is this, and why?"*

```bash
pip install -r requirements.txt -r requirements-api.txt
uvicorn service.api_server:app --port 8000
```

```bash
curl -s -X POST localhost:8000/v1/check -H 'content-type: application/json' \
  -d '{"text":"Dear customer your SBI account will be blocked today. Update KYC now http://sbi-kyc-update.verify-secure.top/login"}'
```

Response (abridged): `api_version`, `detected_kind` (`url` | `message` | `upi`), `risk` (`score` 0-100, `level` Low/Medium/High), `indicators[]` - each with `title`, `detail`, `weight` and an **`evidence`** class (`confirmed` | `heuristic` | `inconclusive` | `ai`) - plus per-URL results and a `limitations` list.

| Endpoint | Purpose |
|---|---|
| `POST /v1/check` | `{text, kind?, resolve_dns?}` -> full evidence report. 422 on invalid input. |
| `GET /v1/feed-info` | Entry count and date of the offline phishing-feed snapshot. |
| `POST /v1/verify` | `{attestation}` -> `{valid, reason}`; checks a report's Ed25519 signature. |
| `GET /v1/public-key` | The issuer public key, key id and key class (`deployment` or `demo`). |
| `GET /v1/health` | Liveness. |

## Design guarantees
- **The submitted URL is never fetched** (SSRF-safe); only an optional DNS lookup is made.
- **Stateless, nothing stored or logged** by the service; the engine is deterministic and rule-based, so the same input gives the same score.
- **Explainable**: every point of the score is attributable to a named, evidence-labelled indicator. Low never means "safe".
- **Third-party calls are opt-in** and server-side: VirusTotal only if the operator sets `VT_API_KEY`; the HTTP service does not forward user text to any LLM.
- Typical latency without DNS or external lookups is a few milliseconds (see the deck benchmark slide).

## What this is not (yet)
No authentication, quotas or persistence: a production deployment would put it behind an API gateway with per-client keys and rate limits, and would use a commercial threat-intelligence licence instead of the free VirusTotal Public API. This repository is a prototype of the trust layer, not a hardened service.
