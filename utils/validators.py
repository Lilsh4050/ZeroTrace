"""Input validation. Everything user-supplied passes through here first.

ZeroTrace NEVER connects to a submitted URL. Validation is purely syntactic
(plus an optional DNS lookup elsewhere), which is what keeps the tool SSRF-safe.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

MAX_URL_LEN = 2048
MAX_MESSAGE_LEN = 5000

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_WS = re.compile(r"\s")
_LABEL_OK = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", re.I)


class ValidationError(ValueError):
    """Raised with a user-friendly message when input is rejected."""


@dataclass
class ParsedURL:
    original: str
    normalized: str
    scheme: str
    host: str            # lowercase, ASCII (punycode) form
    unicode_host: str    # human-readable form (may equal host)
    port: Optional[int]
    has_userinfo: bool
    path: str
    query: str
    scheme_assumed: bool


def inet_aton_like(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse the odd IPv4 notations browsers accept (decimal int, hex, octal, short forms)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0"):
                nums.append(int(p, 8))
            else:
                if not p.isdigit():
                    return None
                nums.append(int(p, 10))
        except ValueError:
            return None
    *head, last = nums
    if any(n > 255 for n in head):
        return None
    if last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = (value << 8) | n
    value = (value << (8 * (4 - len(head)))) | last
    return ipaddress.IPv4Address(value)


def parse_ip_host(host: str):
    """Return (ip_object, obfuscated) if host is an IP in any notation, else None."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h), False
    except ValueError:
        pass
    ip = inet_aton_like(h)
    if ip is not None:
        return ip, True
    return None


def is_public_ip(ip) -> bool:
    """True only for globally routable unicast addresses."""
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return bool(ip.is_global and not ip.is_multicast)


def validate_url(raw: str) -> ParsedURL:
    if raw is None or not str(raw).strip():
        raise ValidationError("Please enter a URL.")
    text = str(raw).strip()
    if len(text) > MAX_URL_LEN:
        raise ValidationError(f"URL is too long (max {MAX_URL_LEN} characters).")
    if _CTRL.search(text) or _WS.search(text):
        raise ValidationError("URL must not contain spaces or control characters.")

    scheme_assumed = False
    lowered = text.lower()
    if "://" not in text:
        # javascript:, data:, mailto: etc. have no '//' - reject explicitly.
        m = re.match(r"^([a-z][a-z0-9+.-]*):", lowered)
        if m and not re.match(r"^[a-z0-9.-]+:\d+(/|$)", lowered):
            raise ValidationError(
                f"Unsupported scheme '{m.group(1)}:'. Only http and https links can be analysed."
            )
        text = "https://" + text
        scheme_assumed = True

    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise ValidationError("This does not look like a valid URL.")

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError(f"Unsupported scheme '{scheme}'. Only http and https links can be analysed.")
    host = (parts.hostname or "").strip(".").lower()
    if not host:
        raise ValidationError("URL has no host name.")

    unicode_host = host
    ip_info = parse_ip_host(host)
    if ip_info is None:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValidationError("Host name contains invalid characters.")
        if len(ascii_host) > 253:
            raise ValidationError("Host name is too long.")
        for label in ascii_host.split("."):
            if not _LABEL_OK.match(label):
                raise ValidationError("Host name contains invalid characters.")
        if "." not in ascii_host:
            raise ValidationError("Host name must contain a dot (e.g. example.com).")
        try:
            unicode_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = ascii_host
        host = ascii_host

    return ParsedURL(
        original=str(raw).strip(),
        normalized=text,
        scheme=scheme,
        host=host,
        unicode_host=unicode_host,
        port=port,
        has_userinfo=parts.username is not None or parts.password is not None,
        path=parts.path or "",
        query=parts.query or "",
        scheme_assumed=scheme_assumed,
    )


def validate_message(raw: str) -> str:
    if raw is None or not str(raw).strip():
        raise ValidationError("Please paste a message to analyse.")
    text = _CTRL.sub("", str(raw)).strip()
    if len(text) > MAX_MESSAGE_LEN:
        raise ValidationError(f"Message is too long (max {MAX_MESSAGE_LEN} characters).")
    if len(text) < 3:
        raise ValidationError("Message is too short to analyse.")
    return text
