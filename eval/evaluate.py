"""Evaluate ZeroTrace's URL heuristics on public data (no network calls, DNS off).
Phishing: Phishing.Database (mitchellkrogza) ACTIVE links. Benign: OpenDNS top-10k domains.
Usage: python eval/evaluate.py phish.txt opendns.txt [N]
"""
import sys, random, json, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from modules.pipeline import run_url_check

# The blocklist is built from the same feed as the phishing test set; using it here would be leakage.
# Evaluate the heuristic engine only.
from modules import blocklist as _bl
_bl._load = lambda: frozenset()

def level(u):
    try:
        r = run_url_check(u, resolve_dns=False)
        return r["risk"]["level"]
    except Exception:
        return "Error"

def main():
    phish_f, ben_f = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
    random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 2036)
    ph = [l.strip() for l in open(phish_f, errors="ignore") if l.startswith("http")]
    ph = random.sample(ph, n)
    be = [l.strip() for l in open(ben_f) if l.strip()]
    be = random.sample(be, min(n, len(be)))
    be = ["https://" + d + "/" for d in be]
    res = {}
    for name, items in (("phishing", ph), ("benign", be)):
        c = {"Low": 0, "Medium": 0, "High": 0, "Error": 0}
        for u in items:
            c[level(u)] = c.get(level(u), 0) + 1
        res[name] = {"n": len(items), **c}
    tp = res["phishing"]["Medium"] + res["phishing"]["High"]
    fp = res["benign"]["Medium"] + res["benign"]["High"]
    res["summary"] = {
        "phishing_flagged_medium_or_high_pct": round(100 * tp / res["phishing"]["n"], 1),
        "phishing_high_pct": round(100 * res["phishing"]["High"] / res["phishing"]["n"], 1),
        "benign_flagged_medium_or_high_pct": round(100 * fp / res["benign"]["n"], 1),
        "benign_high_pct": round(100 * res["benign"]["High"] / res["benign"]["n"], 1),
    }
    print(json.dumps(res, indent=2))
main()
