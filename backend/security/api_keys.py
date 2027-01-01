"""Organization-scoped API keys: ``pgk_<prefix>_<secret>`` hashed with HMAC-SHA-256 + pepper."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from api.config import Settings, get_settings

API_KEY_DISPLAY_PREFIX = "pgk_"
_API_KEY_RE = re.compile(r"^pgk_([A-Za-z0-9]{4,16})_([A-Za-z0-9_\-]{20,128})$")


@dataclass(frozen=True)
class GeneratedApiKey:
    full_key: str
    prefix: str
    key_hash: bytes


def resolve_api_key_pepper(settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    pepper = (settings.api_key_hash_pepper or "").strip()
    if not pepper and not settings.is_local_or_test:
        raise RuntimeError("API_KEY_HASH_PEPPER must be configured outside APP_ENV=local/test.")
    return pepper


def hash_api_key(raw_key: str, pepper: str | None = None) -> bytes:
    if pepper is None:
        pepper = resolve_api_key_pepper()
    return hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).digest()


def generate_api_key() -> GeneratedApiKey:
    prefix = secrets.token_hex(4)  # 8 lowercase hex chars
    secret = secrets.token_urlsafe(32)  # 256 bits of entropy
    full_key = f"pgk_{prefix}_{secret}"
    return GeneratedApiKey(full_key=full_key, prefix=prefix, key_hash=hash_api_key(full_key))


def is_api_key(token: str | None) -> bool:
    return bool(token) and token.startswith("pgk_")  # type: ignore[union-attr]


def parse_api_key(raw_key: str | None) -> tuple[str, str] | None:
    """Return ``(prefix, raw_key)`` when the value matches the API key format."""
    if not raw_key:
        return None
    match = _API_KEY_RE.match(raw_key)
    if not match:
        return None
    return match.group(1), raw_key


def verify_api_key_hash(raw_key: str, stored_hash: bytes | None, pepper: str | None = None) -> bool:
    if not stored_hash:
        return False
    candidate = hash_api_key(raw_key, pepper)
    return hmac.compare_digest(candidate, bytes(stored_hash))
