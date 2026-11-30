"""Static URL analysis. Pure heuristics + (optional) DNS lookup. NEVER fetches the URL.

Every finding is returned as an *indicator* with an evidence class and a weight; the
risk engine combines them. Nothing here claims a site is "malicious" or "safe".
"""
from __future__ import annotations

import re
import socket
import unicodedata
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
from urllib.parse import parse_qs

from utils.helpers import make_indicator
from modules import blocklist
from utils.validators import (
    ParsedURL,
    ValidationError,
    is_public_ip,
    parse_ip_host,
    validate_url,
)

# --- reference data (static, intentionally small and explainable) -------------------

MULTI_PART_SUFFIXES = {
    "co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in", "bank.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.za",
    "com.br", "com.cn", "com.sg", "com.my", "co.jp", "com.pk", "com.bd", "com.np", "com.lk",
    "co.id", "com.hk", "com.tr", "com.mx",
}
TRUSTED_ZONES = {"gov.in", "nic.in"}  # registration restricted to Indian government bodies

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "gq", "ml", "cf", "ga", "click", "country", "kim",
    "work", "support", "rest", "fit", "cam", "icu", "buzz", "monster", "cyou", "sbs", "loan",
    "bid", "win", "review", "stream", "download", "accountant", "date", "party", "trade",
    "cfd", "quest", "vip",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "lnkd.in", "bitly.com",
}
RISKY_EXTENSIONS = {"apk", "exe", "msi", "scr", "bat", "cmd", "vbs", "ps1", "jar", "dmg", "iso"}
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "verification", "secure", "security", "account", "update",
    "confirm", "banking", "wallet", "kyc", "otp", "refund", "reward", "claim", "prize",
    "bonus", "suspend", "unlock", "recover", "authenticate", "payment", "invoice", "helpdesk",
]

# brand -> (keywords, official registered domains). Static & incomplete by design.
BRANDS = {
    "PayPal": (["paypal"], {"paypal.com", "paypal.me"}),
    "Google": (["google", "gmail"], {"google.com", "google.co.in", "gmail.com", "youtube.com", "goo.gl"}),
    "Microsoft": (["microsoft", "office365", "outlook"], {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"}),
    "Apple": (["apple", "icloud"], {"apple.com", "icloud.com"}),
    "Amazon": (["amazon"], {"amazon.com", "amazon.in", "amazon.co.uk", "amzn.in", "amzn.to"}),
    "Flipkart": (["flipkart"], {"flipkart.com"}),
    "Netflix": (["netflix"], {"netflix.com"}),
    "Facebook": (["facebook"], {"facebook.com", "fb.com", "fb.me"}),
    "Instagram": (["instagram"], {"instagram.com"}),
    "WhatsApp": (["whatsapp"], {"whatsapp.com", "whatsapp.net", "wa.me"}),
    "Paytm": (["paytm"], {"paytm.com", "paytmbank.com"}),
    "PhonePe": (["phonepe"], {"phonepe.com"}),
    "Google Pay": (["gpay", "googlepay"], {"google.com", "gpay.app.goo.gl"}),
    "NPCI / UPI": (["npci", "bhimupi"], {"npci.org.in", "bhimupi.org.in"}),
    "SBI": (["sbi", "onlinesbi", "sbionline", "sbibank"], {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbilife.co.in", "sbimf.com"}),
    "HDFC Bank": (["hdfc", "hdfcbank"], {"hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcsec.com", "hdfcergo.com"}),
    "ICICI Bank": (["icici", "icicibank"], {"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"}),
    "Axis Bank": (["axisbank"], {"axisbank.com"}),
    "Kotak": (["kotak"], {"kotak.com"}),
    "IRCTC": (["irctc"], {"irctc.co.in", "irctc.com"}),
    "UIDAI / Aadhaar": (["uidai", "aadhaar", "aadhar"], {"uidai.gov.in"}),
    "DigiLocker": (["digilocker"], {"digilocker.gov.in"}),
    "Income Tax Dept": (["incometax", "incometaxindia"], {"incometax.gov.in", "incometaxindia.gov.in"}),
    "EPFO": (["epfo"], {"epfindia.gov.in"}),
    "India Post": (["indiapost"], {"indiapost.gov.in"}),
    "DHL": (["dhl"], {"dhl.com", "dhl.de"}),
    "FedEx": (["fedex"], {"fedex.com"}),
    "Blue Dart": (["bluedart"], {"bluedart.com"}),
}
_BRAND_KEYWORDS = sorted({(kw, name) for name, (kws, _) in BRANDS.items() for kw in kws})

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ӏ": "l",
    "ο": "o", "α": "a", "ν": "v", "ι": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
})
_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "$": "s", "@": "a", "!": "i", "|": "l"})


# --- helpers ------------------------------------------------------------------------

def registered_domain(host: str) -> tuple[str, str]:
    """Approximate eTLD+1 (no full Public Suffix List, to avoid a dependency). Returns (domain, suffix)."""
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:]), ".".join(labels[-2:])
    if len(labels) >= 2:
        return ".".join(labels[-2:]), labels[-1]
    return host, ""


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _leet_variants(token: str) -> set[str]:
    base = token.translate(_CONFUSABLES).translate(_LEET).replace("rn", "m").replace("vv", "w")
    return {base.replace("1", "l"), base.replace("1", "i")}


def _scripts(text: str) -> set[str]:
    out = set()
    for ch in text:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return out


def resolve_host(host: str, timeout: float = 3.0) -> dict:
    """DNS-only lookup with a hard timeout. We never open a connection to the host."""
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM)
    try:
        infos = fut.result(timeout=timeout)
        ips = sorted({i[4][0] for i in infos})
        return {"status": "ok", "ips": ips}
    except FutTimeout:
        return {"status": "timeout", "ips": []}
    except socket.gaierror as e:
        status = "nxdomain" if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else "error"
        return {"status": status, "ips": []}
    except Exception:
        return {"status": "error", "ips": []}
    finally:
        ex.shutdown(wait=False)


# --- main entry ---------------------------------------------------------------------

FREE_HOSTS = (
    "workers.dev", "pages.dev", "duckdns.org", "github.io", "000webhostapp.com", "webflow.io", "vercel.app",
    "web.app", "firebaseapp.com", "glitch.me", "weeblysite.com", "netlify.app", "herokuapp.com", "blogspot.com",
    "wixsite.com", "ngrok.io", "ngrok-free.app", "r2.dev", "fleek.co", "godaddysites.com", "typedream.app",
    "framer.app", "onrender.com", "repl.co", "replit.app", "surge.sh", "no-ip.org", "ddns.net", "hopto.org",
)
_WP_PATH = re.compile(r"/wp-(content|includes|admin)/", re.I)


def analyze_url(raw: str, resolve_dns: bool = True, resolver=None) -> dict:
    """Analyse one URL string. Returns a JSON-serialisable dict. Never raises on bad input."""
    try:
        p: ParsedURL = validate_url(raw)
    except ValidationError as e:
        return {"ok": False, "error": str(e), "input": str(raw)[:200]}

    ind: list[dict] = []
    host = p.host
    ip_info = parse_ip_host(host)
    reg_domain, suffix = registered_domain(host) if not ip_info else (host, "")
    tld = suffix.split(".")[-1] if suffix else ""
    host_labels = host.split(".")
    reg_label = reg_domain.split(".")[0] if not ip_info else ""
    in_trusted_zone = suffix in TRUSTED_ZONES
    path_query = (p.path + "?" + p.query) if p.query else p.path

    # 1. IP address host
    if ip_info:
        ip, obfuscated = ip_info
        if obfuscated:
            ind.append(make_indicator(
                "ip_obfuscated", "url", "Obfuscated IP address used as host",
                f"The host '{host}' is an IP address written in an unusual notation (resolves to {ip}). "
                "Attackers do this to hide where a link really goes.", 40))
        else:
            ind.append(make_indicator(
                "ip_host", "url", "Link uses a raw IP address instead of a domain name",
                f"Legitimate services almost always use a domain name. This link points directly to {ip}.", 30))
        if not is_public_ip(ip):
            ind.append(make_indicator(
                "internal_ip", "url", "Points to a private / internal network address",
                f"{ip} is not a public Internet address. Such links can target devices inside your own network.", 40))

    # 2. userinfo trick:  https://paypal.com@evil.example/
    if p.has_userinfo:
        ind.append(make_indicator(
            "userinfo_at", "url", "Contains '@' credentials trick",
            "Text before '@' in the address is ignored by browsers, so a trusted-looking name can hide the real host "
            f"('{host}').", 35))

    # 3. IDN / punycode / mixed scripts
    uni = p.unicode_host
    if any(l.startswith("xn--") for l in host_labels) or uni != host:
        scripts = _scripts(uni)
        mixed = len(scripts) > 1
        ind.append(make_indicator(
            "idn_punycode", "url", "Internationalised (punycode) domain name",
            f"The domain is encoded as '{host}' (displays as '{uni}')."
            + (" It mixes several alphabets, a classic look-alike (homograph) trick." if mixed else
               " Look-alike characters from other alphabets can imitate well-known brands."),
            35 if mixed else 22))

    # 4. protocol / port
    if p.scheme == "http" and not p.scheme_assumed:
        ind.append(make_indicator(
            "no_https", "url", "Connection is not encrypted (http)",
            "The link does not use HTTPS. Anything typed on that page can be read or altered in transit.", 8))
    if p.port and p.port not in (80, 443):
        ind.append(make_indicator(
            "odd_port", "url", f"Non-standard port :{p.port}",
            "Ordinary public websites rarely run on unusual ports.", 12))

    # 5. structure
    if not ip_info:
        sub_levels = max(0, len(host_labels) - len(reg_domain.split(".")))
        if sub_levels >= 3:
            ind.append(make_indicator(
                "many_subdomains", "url", f"Unusually many sub-domains ({sub_levels})",
                "Long chains like 'secure.login.bank.evil.example' push the real domain to the end where people don't look.", 12))
        if reg_label.count("-") >= 3 and not reg_label.startswith("xn--"):
            ind.append(make_indicator(
                "many_hyphens", "url", "Many hyphens in the domain name",
                f"'{reg_label}' contains {reg_label.count('-')} hyphens, common in throw-away phishing domains.", 8))
        if tld in SUSPICIOUS_TLDS:
            ind.append(make_indicator(
                "suspicious_tld", "url", f"Domain ends in '.{tld}', a frequently abused extension",
                "Statistically over-represented in phishing/spam campaigns. Many legitimate sites also use it, so this is only a weak signal.", 12))
        if reg_domain in SHORTENERS:
            ind.append(make_indicator(
                "shortener", "url", "Link-shortening service",
                "The real destination is hidden. ZeroTrace deliberately does not open or expand the link (that would mean visiting "
                "an untrusted address), so the final destination is unknown.", 15, evidence="inconclusive"))
    if len(p.normalized) > 200:
        ind.append(make_indicator("very_long", "url", "Very long URL", "URLs over 200 characters are often used to hide the interesting part.", 10))
    elif len(p.normalized) > 100:
        ind.append(make_indicator("long_url", "url", "Long URL", "Long URLs can hide the real destination.", 5))
    if p.query and len(re.findall(r"%[0-9a-fA-F]{2}", p.normalized)) >= 5:
        ind.append(make_indicator("encoding", "url", "Heavy percent-encoding", "Many encoded characters can hide what the link really contains.", 8))

    # 6. open-redirect style parameters
    try:
        qs = parse_qs(p.query)
    except Exception:
        qs = {}
    for k, vals in qs.items():
        if k.lower() in {"url", "redirect", "redir", "next", "goto", "dest", "target", "link", "return", "continue"} and any(
            re.match(r"(?i)https?://", v) for v in vals
        ):
            ind.append(make_indicator(
                "redirect_param", "url", "Contains an embedded redirect to another site",
                f"The parameter '{k}' carries another web address. Trusted sites with open-redirect flaws are used to launder phishing links.", 15))
            break

    # 7. risky file download
    last_seg = p.path.rsplit("/", 1)[-1].lower()
    ext = last_seg.rsplit(".", 1)[-1] if "." in last_seg else ""
    if ext in RISKY_EXTENSIONS:
        ind.append(make_indicator(
            "risky_download", "url", f"Link points to a '.{ext}' file",
            "Installable/executable files from unknown links are a primary malware route (fake banking and 'KYC' apps are commonly delivered as .apk).", 30))

    # 8. brand impersonation / typosquatting
    if not ip_info and not in_trusted_zone and suffix != "bank.in":
        brand_host = p.unicode_host if p.unicode_host != host else host
        host_wo_suffix = brand_host[: -len(suffix)].strip(".") if suffix and brand_host.endswith(suffix) else brand_host
        tokens = [t for t in re.split(r"[.\-_]", host_wo_suffix) if t]
        flagged_brand = None
        for kw, name in _BRAND_KEYWORDS:
            official = BRANDS[name][1]
            if reg_domain in official:
                continue
            hit = any(t == kw or (len(kw) >= 5 and kw in t) for t in tokens)
            if hit:
                flagged_brand = name
                ind.append(make_indicator(
                    "brand_impersonation", "url", f"Uses the name '{name}' on an unrelated domain",
                    f"'{reg_domain}' is not a known official {name} domain, yet its name contains '{kw}'. "
                    "Impersonating a trusted brand inside the domain is the most common phishing pattern. "
                    "(Checked against a small built-in list of official domains, which is incomplete.)", 45))
                break
        if not flagged_brand:
            brand_names = {kw: name for kw, name in _BRAND_KEYWORDS if len(kw) >= 5}
            for t in tokens:
                for kw, name in brand_names.items():
                    if reg_domain in BRANDS[name][1] or t == kw:
                        continue
                    if kw in _leet_variants(t) or (len(kw) >= 6 and levenshtein(t, kw) == 1):
                        ind.append(make_indicator(
                            "typosquat", "url", f"Look-alike spelling of '{kw}'",
                            f"'{t}' is one character-swap away from '{kw}' ({name}). Typosquatting relies on people not noticing the difference.", 45))
                        flagged_brand = name
                        break
                if flagged_brand:
                    break
        if not flagged_brand:
            low_path = path_query.lower()
            for kw, name in _BRAND_KEYWORDS:
                if len(kw) >= 4 and kw in low_path and reg_domain not in BRANDS[name][1]:
                    ind.append(make_indicator(
                        "brand_in_path", "url", f"'{name}' mentioned in the path of an unrelated domain",
                        f"The page address mentions '{kw}', but the site itself ('{reg_domain}') is not an official {name} domain.", 15))
                    break

    # 9. suspicious words
    if not ip_info:
        hay = (host + " " + path_query).lower()
        found = [w for w in SUSPICIOUS_WORDS if w in hay]
        if found:
            n = len(found)
            ind.append(make_indicator(
                "suspicious_words", "url", "Security/payment lure words in the address",
                f"Found: {', '.join(found[:6])}. Phishing pages often use words like these to look official. Common on real sites too, so only a weak signal on its own.",
                5 if n == 1 else 10 if n == 2 else 16))

    # 9a. offline known-phishing feed (confirmed intelligence, snapshot-dated)
    if not ip_info:
        hit = blocklist.match(host)
        if hit:
            ind.append(make_indicator(
                "known_phishing_feed", "threat_intel", "Listed in a public phishing feed",
                f"The domain '{hit}' appears in the Phishing.Database community feed "
                f"(snapshot {blocklist.snapshot_info()['snapshot_date']}). Feeds can lag behind takedowns, so verify before assuming it is still live.",
                70, evidence="confirmed"))

    # 9b. free hosting / dynamic DNS and hacked-CMS path patterns (weak, context signals)
    if not ip_info:
        if any(host == h or host.endswith("." + h) for h in FREE_HOSTS):
            ind.append(make_indicator(
                "free_hosting", "url", "Hosted on a free / user-content platform",
                "Free hosting and dynamic-DNS domains are used by many legitimate hobby sites, but also by a large share of "
                "short-lived phishing pages, because anyone can publish there without a registered domain.", 22))
        if _WP_PATH.search(p.path) and last_seg.endswith((".php", ".html", ".htm")):
            ind.append(make_indicator(
                "hacked_cms_path", "url", "Script inside a CMS content/plugin folder",
                "Pages served from WordPress upload/plugin folders (wp-content, wp-includes) are a common sign of a hacked site "
                "hosting a phishing kit. Real sites rarely expose login forms there.", 15))

    # 10. DNS (lookup only - no connection is ever made to the host)
    dns = {"status": "skipped", "ips": []}
    if ip_info:
        dns = {"status": "ip_literal", "ips": [str(ip_info[0])]}
    elif resolve_dns:
        dns = (resolver or resolve_host)(host)
        if dns["status"] == "ok":
            bad = []
            for s in dns["ips"]:
                ipinfo = parse_ip_host(s)
                if ipinfo and not is_public_ip(ipinfo[0]):
                    bad.append(s)
            if bad:
                ind.append(make_indicator(
                    "dns_internal", "url", "Domain resolves to a private / internal address",
                    f"The domain points to {', '.join(bad)}, which is not on the public Internet. "
                    "This is a known technique for attacking internal systems (DNS rebinding / SSRF).", 40))
        elif dns["status"] == "nxdomain":
            ind.append(make_indicator(
                "dns_nxdomain", "url", "Domain does not currently resolve",
                "No DNS record was found. The domain may be fake, mistyped, or already taken down.", 10, evidence="inconclusive"))
        else:
            ind.append(make_indicator(
                "dns_unavailable", "url", "DNS check could not be completed",
                "The lookup timed out or failed, so domain existence is unknown.", 0, evidence="inconclusive"))

    return {
        "ok": True,
        "input": p.original,
        "url": p.normalized,
        "host": host,
        "unicode_host": uni,
        "registered_domain": reg_domain,
        "scheme": p.scheme,
        "in_trusted_zone": in_trusted_zone,
        "dns": dns,
        "indicators": ind,
    }
