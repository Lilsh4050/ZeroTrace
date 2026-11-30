from modules.message_analyzer import analyze_message, extract_urls

OK_DNS = lambda h: {"status": "ok", "ips": ["93.184.216.34"]}


def ids(text):
    r = analyze_message(text, resolver=OK_DNS)
    assert r["ok"], r
    return {i["id"] for i in r["indicators"]}


def test_normal_message_clean():
    assert ids("Hi, are we still meeting at 5pm tomorrow? Agenda is on https://github.com/foo/bar") == set()


def test_genuine_otp_sms_not_flagged_as_credential_request():
    r = ids("Your OTP is 482913. Do not share it with anyone. - HDFC Bank")
    assert "credential_request" not in r


def test_kyc_scam():
    r = ids("Dear customer your SBI account will be blocked today. Update KYC immediately and share OTP to verify.")
    assert {"urgency", "account_threat", "kyc", "credential_request", "generic_greeting"} <= r


def test_digital_arrest():
    assert "digital_arrest" in ids("This is CBI. Digital arrest warrant issued. Join video call now.")


def test_hinglish():
    r = ids("Aapka khata band ho jayega, abhi KYC update karo, link par click karo")
    assert {"urgency", "account_threat", "kyc", "click_link"} <= r


def test_job_scam_and_install_and_payment():
    assert "job_scam" in ids("Part-time work from home, earn Rs 5000 per day. Join Telegram group.")
    assert "install_app" in ids("Install kyc_update.apk now")
    assert "payment_pressure" in ids("Pay customs fee of Rs 49 to release your parcel")


def test_url_extraction_variants():
    t = "see https://a.example.com/x, www.b.example.org and sbi-kyc.top/login. mail me at user@gmail.com"
    found = [u for u, _, _ in extract_urls(t)]
    assert "https://a.example.com/x" in found
    assert "www.b.example.org" in found
    assert "sbi-kyc.top/login" in found
    assert not any("gmail" in u for u in found)


def test_message_links_are_analysed():
    r = analyze_message("Update now http://sbi-kyc-update.verify-secure.top/login", resolver=OK_DNS)
    assert r["urls"] and r["urls"][0]["ok"]
    assert any(i["id"] == "brand_impersonation" for i in r["urls"][0]["indicators"])


def test_url_cap():
    text = " ".join(f"https://site{i}.example.com" for i in range(8))
    r = analyze_message(text, resolver=OK_DNS)
    assert len(r["urls"]) == 5 and any(i["id"] == "many_links" for i in r["indicators"])


def test_empty_and_huge_input():
    assert analyze_message("")["ok"] is False
    assert analyze_message("   ")["ok"] is False
    assert analyze_message("a" * 6000)["ok"] is False


def test_unicode_and_weird_input_does_not_crash():
    for t in ["नमस्ते बैंक खाता", "🙂🙂🙂🙂🙂", "<script>alert(1)</script>", "%%%%%%%%%"]:
        assert analyze_message(t, resolver=OK_DNS)["ok"] is True
