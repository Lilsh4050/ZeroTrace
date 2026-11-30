from modules.message_analyzer import analyze_message, extract_urls
from modules.pipeline import run_message_check, run_upi_check
from modules.upi_analyzer import extract_upi_items, analyze_vpa

OK_DNS = lambda h: {"status": "ok", "ips": ["93.184.216.34"]}


def ids(t):
    return {i["id"] for i in analyze_message(t, resolver=OK_DNS)["indicators"]}


def test_upi_refund_lure_link_is_high():
    r = run_upi_check("upi://pay?pa=sbi.refund.desk@ybl&pn=SBI%20Refund%20Dept&am=4999&cu=INR")
    got = {i["id"] for i in r["indicators"]}
    assert {"upi_official_name", "upi_prefilled_amount", "upi_payee_name_claim"} <= got
    assert r["risk"]["level"] == "High" and "cannot tell" in " ".join(r["limitations"])


def test_ordinary_vpas_are_low_and_unknown_handle_is_inconclusive():
    assert run_upi_check("rahul.sharma@oksbi")["risk"]["level"] == "Low"
    assert run_upi_check("9876543210@ybl")["risk"]["level"] == "Low"
    unk = [i for i in analyze_vpa("name@weirdbank") if i["id"] == "upi_unknown_handle"][0]
    assert unk["evidence"] == "inconclusive"


def test_upi_input_validation():
    for bad in ["", "   ", "not a upi id", "a@b", "x" * 600, "http://example.com", "name @bank"]:
        assert run_upi_check(bad)["ok"] is False, bad


def test_upi_malformed_and_collect_links():
    assert "upi_collect_link" in {i["id"] for i in run_upi_check("upi://collect?pa=a1@ybl")["indicators"]}
    assert "upi_no_payee" in {i["id"] for i in run_upi_check("upi://pay?pn=X")["indicators"]}


def test_upi_pin_to_receive_and_collect_request():
    r = ids("To receive Rs 5000 refund, enter your UPI PIN and approve the collect request")
    assert {"upi_pin_receive", "upi_collect"} <= r


def test_upi_warning_messages_not_flagged():
    assert not ({"upi_pin_receive", "upi_collect", "credential_request"} & ids(
        "Never enter your UPI PIN to receive money. Do not approve collect request from strangers."))


def test_vpa_extraction_not_confused_with_email():
    t = "email me at user@gmail.com, pay rahul@oksbi for lunch"
    kinds = [(k, v) for k, v, _, _ in extract_upi_items(t)]
    assert ("vpa", "rahul@oksbi") in kinds and not any("gmail" in v for _, v in kinds)
    assert extract_upi_items("write to someone@weirdword tomorrow") == []  # no UPI context, unknown handle


def test_message_with_upi_link_analysed_and_highlighted():
    r = analyze_message("Claim refund now upi://pay?pa=refund.desk@okaxis&am=999", resolver=OK_DNS)
    assert any(i["id"] == "upi_prefilled_amount" for i in r["indicators"])
    assert any("UPI" in s["label"] for s in r["spans"])
    assert not extract_urls("upi://pay?pa=a@ybl")  # not treated as a web URL


# ---- Hindi (Devanagari)
def test_hindi_scam_detected():
    r = ids("आपका खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें। ओटीपी शेयर करें")
    assert {"urgency", "account_threat", "kyc", "credential_request"} <= r


def test_hindi_digital_arrest_and_prize_and_job():
    assert "digital_arrest" in ids("डिजिटल अरेस्ट वारंट जारी हुआ है, वीडियो कॉल पर सीबीआई अधिकारी से बात करें")
    assert "prize_lure" in ids("बधाई हो! आपने लॉटरी जीत ली है")
    assert "job_scam" in ids("घर बैठे कमाएं, टेलीग्राम ग्रुप जॉइन करें")


def test_hindi_warning_not_flagged_as_credential_request():
    assert "credential_request" not in ids("किसी को ओटीपी शेयर न करें। कभी भी पिन न बताएं")


def test_hindi_normal_message_clean():
    assert ids("कल शाम 5 बजे मीटिंग है, कृपया समय पर आएं") == set()


def test_pipeline_hindi_high_and_report_for_upi():
    from modules.report_generator import to_markdown, to_json
    assert run_message_check("आपका खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें। ओटीपी शेयर करें", resolver=OK_DNS)["risk"]["level"] == "High"
    a = run_upi_check("customer.care.help@paytm")
    assert "UPI ID / payment link" in to_markdown(a) and to_json(a)
