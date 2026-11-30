"""Decode a QR code from an uploaded image (UPI payment QRs, link QRs). Offline, no network."""
from __future__ import annotations

MAX_BYTES = 5 * 1024 * 1024


def decode_qr(data: bytes) -> tuple[str | None, str | None]:
    """Return (payload, error). The image is only decoded, never stored."""
    if not data:
        return None, "Empty file."
    if len(data) > MAX_BYTES:
        return None, "Image is larger than 5 MB."
    try:
        import cv2
        import numpy as np
    except Exception:
        return None, "QR decoding is not available on this server."
    arr = np.frombuffer(data, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None, "That file is not a readable image (use PNG or JPG)."
    h, w = img.shape[:2]
    if h * w > 25_000_000:
        return None, "Image dimensions are too large."
    det = cv2.QRCodeDetector()
    variants = [img, cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)]
    if max(h, w) < 600:
        variants.append(cv2.resize(img, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST))
    for v in variants:
        try:
            text, _pts, _ = det.detectAndDecode(v)
        except Exception:
            continue
        if text:
            return text.strip()[:2000], None
    return None, "No QR code could be read. Try a sharper, closer photo with the whole code visible."
