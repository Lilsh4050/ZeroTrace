# Threat model & limitations

| Threat | Mitigation | Residual risk |
|---|---|---|
| SSRF: attacker submits an internal URL hoping the server fetches it | Submitted URLs are never fetched. Only an optional DNS lookup runs; private / loopback / link-local / obfuscated IPs are flagged and never sent to third parties | DNS lookup itself reveals the hostname to the resolver |
| XSS via analysed text | All output HTML-escaped; highlights built from escaped text | Streamlit markdown rendering of third-party content |
| Prompt injection against the AI | AI explanation receives finding titles only; second opinion uses a fixed-label JSON schema, quotes must appear verbatim in the message, output can only add capped risk and can never lower a score or call content safe | A malicious message could add up to 2 low-weight AI indicators |
| Secret leakage | Keys only in environment / Streamlit secrets; never logged or returned; .gitignore blocks .env | Keys pasted into chat or forms by users |
| Abuse / cost | Per-session rate limit (15 per 10 min), input length caps | Per-session only; a gateway rate limiter is future work |
| False reassurance | Low is labelled "low-risk indicators, NOT a guarantee"; the tool never says "safe" | Users may still over-trust a Low result |
| Privacy | Nothing stored or logged; third-party services opt-in | Hosting platform logs are outside our control |

Known limits: heuristics have false positives and negatives (see `eval/README.md`: URL-only recall on live phishing is ~15%); brand and UPI-handle lists are small; a UPI ID carries no verified identity; the page behind a link is never inspected.
