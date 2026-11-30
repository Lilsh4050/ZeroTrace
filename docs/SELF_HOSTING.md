# Self-hosting and scale notes

ZeroTrace's engine is deterministic, rule-based and **needs no external service to run**: the phishing feed snapshot ships with the code, DNS lookup is optional, and Gemini / VirusTotal are opt-in. That makes it deployable inside an organisation's own boundary (on-prem or an India-region / sovereign cloud) with no data leaving it.

```bash
docker build -t zerotrace .
docker run -p 8000:8000 -e ZT_SIGNING_KEY="<base64 32 bytes>" zerotrace          # HTTP API (OpenAPI at /docs)
docker run -p 8501:8501 zerotrace streamlit run app.py --server.address 0.0.0.0  # web UI
```
**Honesty note:** the Dockerfile is provided and follows the standard pattern, but it was **not built or run in the authoring sandbox** (no Docker daemon there). The same service was run directly with `uvicorn`, which is what the numbers below measure.

## Measured throughput (one small machine, not a production claim)
`python eval/loadtest.py http://127.0.0.1:8000 3000 16` against `uvicorn --workers 2` on a **2-vCPU** sandbox, with the load generator on the same machine, 5 representative inputs (scam message, phishing URL, benign URL, UPI link, genuine OTP SMS), DNS off, every response Ed25519-signed:

| metric | result |
|---|---|
| requests / errors | 3000 / 0 |
| throughput | ~120 requests/s |
| latency p50 / p95 / p99 | ~101 / 188 / 242 ms (at 16 concurrent clients, includes queueing) |

Raw output: `eval/loadtest_result.json`. The engine itself is CPU-bound and stateless, so it scales horizontally behind a load balancer; we have **not** load-tested beyond one machine, and UPI-scale traffic (billions of transactions a month) would need a gateway, caching of repeated inputs, a shared feed store and real capacity planning.

## What would be needed for production
Authentication and per-client quotas, a managed key (HSM/KMS) for report signing instead of an environment variable, scheduled refresh of the phishing feed, a commercial threat-intelligence licence, observability, and a security review of the service.
