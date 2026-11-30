from modules.ai_explainer import explain_with_gemini, rule_based_explanation
from modules.pipeline import run_url_check
from modules.threat_intel import lookup_virustotal, url_id

OK_DNS = lambda h: {"status": "ok", "ips": ["93.184.216.34"]}


class Resp:
    def __init__(self, code, data=None):
        self.status_code, self._d = code, data

    def json(self):
        if self._d is None:
            raise ValueError
        return self._d


def _analysis():
    return run_url_check("http://sbi-kyc-update.verify-secure.top/login", resolver=OK_DNS)


def test_rule_based_explanation_always_available():
    a = _analysis()
    assert "HIGH" in a["explanation"] and "Main reasons" in a["explanation"]


def test_ai_not_configured_when_no_key():
    assert explain_with_gemini(_analysis(), None)["status"] == "not_configured"


def test_ai_success_and_prompt_has_no_raw_input():
    sent = {}

    def post(url, headers, json, timeout):
        sent["body"] = str(json)
        return Resp(200, {"candidates": [{"content": {"parts": [{"text": "This link looks risky because it imitates a bank."}]}}]})

    out = explain_with_gemini(_analysis(), "key", http_post=post)
    assert out["status"] == "ok"
    assert "sbi-kyc-update" not in sent["body"]  # raw URL never leaves the server


def test_ai_failures_fall_back():
    def boom(*a, **k):
        raise TimeoutError()

    assert explain_with_gemini(_analysis(), "k", http_post=boom)["status"] == "unavailable"
    assert explain_with_gemini(_analysis(), "k", http_post=lambda *a, **k: Resp(500))["status"] == "unavailable"
    assert explain_with_gemini(_analysis(), "k", http_post=lambda *a, **k: Resp(200, {"bad": 1}))["status"] == "unavailable"


def test_ai_unsafe_claim_is_rejected():
    post = lambda *a, **k: Resp(200, {"candidates": [{"content": {"parts": [{"text": "This site is completely safe."}]}}]})
    assert explain_with_gemini(_analysis(), "k", http_post=post)["status"] == "rejected"


def test_pipeline_survives_ai_failure():
    def boom(*a, **k):
        raise RuntimeError

    r = run_url_check("https://example.com", resolver=OK_DNS, ai_key="k", ai_func=lambda a, k, m: {"status": "unavailable", "text": ""})
    assert r["ok"] and r["ai"]["status"] == "unavailable" and r["explanation"]


def test_vt_statuses():
    key = "k"
    mk = lambda stats: Resp(200, {"data": {"attributes": {"last_analysis_stats": stats}}})
    assert lookup_virustotal("http://a.example", None)["status"] == "not_configured"
    assert lookup_virustotal("http://a.example", key, http_get=lambda *a, **k: mk({"malicious": 5, "harmless": 60}))["status"] == "malicious"
    assert lookup_virustotal("http://a.example", key, http_get=lambda *a, **k: mk({"malicious": 1, "harmless": 60}))["status"] == "suspicious"
    assert lookup_virustotal("http://a.example", key, http_get=lambda *a, **k: mk({"malicious": 0, "harmless": 60}))["status"] == "no_detections"
    assert lookup_virustotal("http://a.example", key, http_get=lambda *a, **k: Resp(404))["status"] == "not_found"
    for code in (401, 429, 500):
        assert lookup_virustotal("http://a.example", key, http_get=lambda *a, c=code, **k: Resp(c))["status"] == "unavailable"

    def boom(*a, **k):
        raise ConnectionError()

    assert lookup_virustotal("http://a.example", key, http_get=boom)["status"] == "unavailable"
    assert lookup_virustotal("http://a.example", key, http_get=lambda *a, **k: Resp(200, {"x": 1}))["status"] == "unavailable"


def test_vt_url_id_encoding():
    assert "=" not in url_id("http://example.com/")


def test_gemini_503_falls_back_to_next_model():
    from modules.gemini_client import call_gemini

    class R:
        def __init__(self, code, body=None):
            self.status_code, self._b = code, body or {}
        def json(self):
            return self._b

    seen = []

    def post(url, **kw):
        seen.append(url)
        if len(seen) == 1:
            return R(503)
        return R(200, {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]})

    out = call_gemini("hi", "KEY", "gemini-2.5-flash", http_post=post)
    assert out["status"] == "ok" and len(seen) == 2 and "gemini-2.5-flash" not in seen[1]
