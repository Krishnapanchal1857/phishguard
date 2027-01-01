"""Redaction helpers for logs, audit metadata, previews and error surfaces."""

from __future__ import annotations

import hashlib
import hmac
import html
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from api.config import get_settings

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|authorization|cookie|api[_-]?key|private[_-]?key|"
    r"credential|otp|mfa|recovery|pepper|session|signature|key_hash|set-cookie|access_key|"
    r"auth_key|client_secret|bearer|totp)",
    re.IGNORECASE,
)

SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "code",
        "key",
        "api_key",
        "apikey",
        "signature",
        "sig",
        "password",
        "passwd",
        "pwd",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "otp",
        "mfa",
        "secret",
        "client_secret",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "sas",
        "sig",
    }
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]{0,4000}>")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_WS_RE = re.compile(r"\s+")


def is_sensitive_key(key: Any) -> bool:
    return bool(_SENSITIVE_KEY_RE.search(str(key)))


def redact_mapping(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact values whose keys look sensitive."""
    if depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if is_sensitive_key(key_str):
                result[key_str] = REDACTED
            else:
                result[key_str] = redact_mapping(item, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple, set)):
        return [redact_mapping(item, depth=depth + 1) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)[:500]


def redact_url(url: str | None) -> str | None:
    """Strip userinfo, sensitive query parameter values and fragments from a URL."""
    if not url:
        return url
    raw = str(url).strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0][:2048]
    if not parts.scheme or not parts.netloc:
        return raw.split("#", 1)[0][:2048]
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and not ((parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    # Userinfo (if any) is dropped entirely.
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    safe_pairs: list[tuple[str, str]] = []
    for key, value in query_pairs:
        if key.lower() in SENSITIVE_QUERY_KEYS or is_sensitive_key(key):
            safe_pairs.append((key, REDACTED))
        else:
            safe_pairs.append((key[:80], value[:200]))
    query = urlencode(safe_pairs, doseq=True)
    return urlunsplit((parts.scheme, netloc, parts.path[:1024], query, ""))


def redact_email(email: str | None) -> str:
    if not email or "@" not in str(email):
        return REDACTED
    local, _, domain = str(email).partition("@")
    if not local or not domain:
        return REDACTED
    return f"{local[0]}***@{domain}"


def _pepper() -> str:
    settings = get_settings()
    return settings.api_key_hash_pepper or settings.password_pepper or ""


def hash_ip(ip: str | None, pepper: str | None = None) -> str:
    """Keyed hash of an IP address for audit/security telemetry (never store raw IPs)."""
    value = (ip or "").strip()
    key = (pepper if pepper is not None else _pepper()).encode("utf-8")
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def redact_ip(ip: str | None) -> str:
    return f"ip_{hash_ip(ip)[:16]}"


def strip_control(text: str) -> str:
    return _CONTROL_RE.sub("", str(text))


def _redact_embedded_urls(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        return redact_url(match.group(0)) or REDACTED

    return _URL_RE.sub(_replace, text)


def redact_preview(text: str | None, max_len: int = 160) -> str:
    """Bounded, redacted plain-text preview safe for scan history and logs."""
    if not text:
        return ""
    cleaned = str(text)
    cleaned = _TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    cleaned = strip_control(cleaned)
    cleaned = _redact_embedded_urls(cleaned)
    cleaned = _EMAIL_RE.sub(lambda m: redact_email(m.group(0)), cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def redact_text(text: str | None, max_len: int = 500) -> str:
    if not text:
        return ""
    cleaned = _redact_embedded_urls(strip_control(str(text)))
    cleaned = _EMAIL_RE.sub(lambda m: redact_email(m.group(0)), cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def redact_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    if not headers:
        return {}
    return redact_mapping(dict(headers))
