# Evaluation on public data (URL heuristics only)

Reproduce: `python eval/evaluate.py <phishing-links.txt> <benign-domains.txt> 2000 2036`

* Phishing: 2,000 random live links from [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) (`phishing-links-ACTIVE.txt`).
* Benign: 2,000 random domains from the [OpenDNS top-10k list](https://github.com/opendns/public-domain-lists), tested as `https://<domain>/` homepages.
* DNS, VirusTotal and AI are OFF, so this measures the offline URL-string heuristics only.
* Tuning used seed 1; the numbers below use a different, held-out seed (2036).

| | Low | Medium | High |
|---|---|---|---|
| Phishing (n=2000) | 1702 | 268 | 27 |
| Benign (n=2000) | 1970 | 30 | 0 |

Held-out result: **14.8%** of live phishing URLs flagged Medium/High (1.4% High), **1.5%** of top sites flagged Medium (0% High).

## What this honestly says
* URL-string heuristics alone catch only a small share of today's phishing: most live phishing sits on free-hosting or
  compromised sites whose address looks ordinary. A Low result is therefore never reported as "safe".
* This is exactly why ZeroTrace adds the message/UPI context analysis, optional VirusTotal reputation lookups and the opt-in AI second opinion on top of URL checks.
* The benign set is homepages of popular sites, which is easier than real-world benign links, so the false-positive rate is optimistic.
* The list is not a benchmark of the full product; it is a reproducible sanity check with the weaknesses stated.
