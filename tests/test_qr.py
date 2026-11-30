import cv2

from modules.qr import decode_qr
from modules.detect import detect_kind


def _png(text):
    q = cv2.QRCodeEncoder.create().encode(text)
    q = cv2.resize(q, None, fx=6, fy=6, interpolation=cv2.INTER_NEAREST)
    q = cv2.copyMakeBorder(q, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    return cv2.imencode(".png", q)[1].tobytes()


def test_decodes_upi_and_routes_to_upi():
    payload, err = decode_qr(_png("upi://pay?pa=refund.helpdesk@okaxis&am=4999"))
    assert err is None and payload.startswith("upi://pay")
    assert detect_kind(payload) == "upi"


def test_decodes_link_and_routes_to_url():
    payload, _ = decode_qr(_png("https://sbi-kyc-update.top/login"))
    assert detect_kind(payload) == "url"


def test_bad_inputs_return_errors_not_exceptions():
    assert decode_qr(b"")[0] is None
    assert decode_qr(b"not an image")[1]
    assert decode_qr(b"0" * (6 * 1024 * 1024))[1]
