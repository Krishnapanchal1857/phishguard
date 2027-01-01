"""JWT access tokens: EdDSA (configured keys) with an ephemeral HS256 local/test fallback."""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from jwt import ExpiredSignatureError, InvalidTokenError

from api.config import Settings, get_settings

logger = logging.getLogger("phishguard.security.tokens")

_ephemeral_secret: bytes | None = None
_REQUIRED_CLAIMS = ["sub", "email", "amr", "auth_time", "iat", "exp", "jti", "type"]


class TokenError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AccessTokenClaims:
    user_id: uuid.UUID
    email: str
    amr: list[str]
    auth_time: datetime
    issued_at: datetime
    expires_at: datetime
    jti: str
    org_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


def _decode_key_b64(value: str) -> bytes:
    value = (value or "").strip()
    if "BEGIN" in value:
        return value.encode("utf-8")
    compact = "".join(value.split())
    padded = compact + "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        try:
            return base64.urlsafe_b64decode(padded)
        except Exception as exc:  # pragma: no cover - malformed config
            raise TokenError("token_configuration_error", "AUTH_JWT key material is not valid base64.") from exc


def _get_ephemeral_secret() -> bytes:
    global _ephemeral_secret
    if _ephemeral_secret is None:
        _ephemeral_secret = secrets.token_bytes(48)
    return _ephemeral_secret


def _resolve_keys(settings: Settings) -> tuple[str, Any, Any, str]:
    """Return (algorithm, signing_key, verification_key, kid)."""
    private_b64 = (settings.auth_jwt_private_key_b64 or "").strip()
    public_b64 = (settings.auth_jwt_public_key_b64 or "").strip()
    configured_alg = (settings.auth_jwt_algorithm or "EdDSA").strip()
    kid = settings.auth_jwt_key_id or "default"

    if not private_b64 and not public_b64:
        if not settings.is_local_or_test:
            raise TokenError(
                "token_signing_unavailable",
                "AUTH_JWT_PRIVATE_KEY_B64/AUTH_JWT_PUBLIC_KEY_B64 are required outside local/test.",
            )
        return "HS256", _get_ephemeral_secret(), _get_ephemeral_secret(), kid

    alg = "EdDSA" if configured_alg.lower() in {"eddsa", "ed25519"} else configured_alg.upper()
    if alg == "HS256":
        if not private_b64:
            raise TokenError("token_configuration_error", "AUTH_JWT_PRIVATE_KEY_B64 is required for HS256.")
        key = _decode_key_b64(private_b64)
        return alg, key, key, kid

    signing_key = None
    verification_key = None
    if private_b64:
        private_pem = _decode_key_b64(private_b64)
        try:
            signing_key = serialization.load_pem_private_key(private_pem, password=None)
        except Exception as exc:
            raise TokenError("token_configuration_error", "AUTH_JWT_PRIVATE_KEY_B64 is not a valid PEM private key.") from exc
        verification_key = signing_key.public_key()
    if public_b64:
        public_pem = _decode_key_b64(public_b64)
        try:
            verification_key = serialization.load_pem_public_key(public_pem)
        except Exception as exc:
            raise TokenError("token_configuration_error", "AUTH_JWT_PUBLIC_KEY_B64 is not a valid PEM public key.") from exc
    if signing_key is None:
        raise TokenError("token_signing_unavailable", "No JWT signing key is configured.")
    if verification_key is None:  # pragma: no cover - defensive
        raise TokenError("token_configuration_error", "No JWT verification key is configured.")
    return alg, signing_key, verification_key, kid


def create_access_token(
    user_id: uuid.UUID | str,
    email: str,
    *,
    amr: list[str] | tuple[str, ...] = ("pwd",),
    auth_time: datetime | None = None,
    org_id: uuid.UUID | str | None = None,
    session_id: uuid.UUID | str | None = None,
    ttl_seconds: int | None = None,
    settings: Settings | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a signed short-lived access JWT with the contract claims."""
    settings = settings or get_settings()
    alg, signing_key, _verification_key, kid = _resolve_keys(settings)
    now = datetime.now(UTC)
    auth_time = auth_time or now
    if auth_time.tzinfo is None:
        auth_time = auth_time.replace(tzinfo=UTC)
    ttl = int(ttl_seconds if ttl_seconds is not None else settings.access_token_ttl_seconds)
    expires = now + timedelta(seconds=ttl)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "amr": list(amr),
        "auth_time": int(auth_time.timestamp()),
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": str(uuid.uuid4()),
        "type": "access",
    }
    if org_id is not None:
        payload["org_id"] = str(org_id)
    if session_id is not None:
        payload["sid"] = str(session_id)
    if extra_claims:
        for key, value in extra_claims.items():
            if key not in payload:
                payload[key] = value
    headers = {"kid": kid, "typ": "JWT"}
    return jwt.encode(payload, signing_key, algorithm=alg, headers=headers)


def decode_access_token(
    token: str, *, settings: Settings | None = None, verify_exp: bool = True
) -> AccessTokenClaims:
    """Validate an access JWT and return typed claims. Raises TokenError on failure."""
    settings = settings or get_settings()
    if not token or not isinstance(token, str):
        raise TokenError("invalid_token", "Access token is missing.")
    alg, _signing_key, verification_key, _kid = _resolve_keys(settings)
    try:
        payload = jwt.decode(
            token,
            verification_key,
            algorithms=[alg],
            options={"verify_aud": False, "verify_iss": False, "verify_exp": verify_exp},
        )
    except ExpiredSignatureError as exc:
        raise TokenError("token_expired", "Access token has expired.") from exc
    except InvalidTokenError as exc:
        raise TokenError("invalid_token", "Access token is invalid.") from exc
    if not isinstance(payload, dict):
        raise TokenError("invalid_token", "Access token is invalid.")
    missing = [claim for claim in _REQUIRED_CLAIMS if claim not in payload]
    if missing:
        raise TokenError("invalid_token", "Access token is missing required claims.")
    if payload.get("type") != "access":
        raise TokenError("invalid_token", "Token is not an access token.")
    amr = payload.get("amr")
    if not isinstance(amr, list) or not all(isinstance(item, str) for item in amr):
        raise TokenError("invalid_token", "Access token has an invalid amr claim.")
    try:
        user_id = uuid.UUID(str(payload["sub"]))
        auth_time = datetime.fromtimestamp(int(payload["auth_time"]), tz=UTC)
        issued_at = datetime.fromtimestamp(int(payload["iat"]), tz=UTC)
        expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
    except (ValueError, TypeError, OverflowError, OSError) as exc:
        raise TokenError("invalid_token", "Access token has malformed claims.") from exc
    org_id: uuid.UUID | None = None
    if payload.get("org_id"):
        try:
            org_id = uuid.UUID(str(payload["org_id"]))
        except ValueError:
            org_id = None
    session_id: uuid.UUID | None = None
    if payload.get("sid"):
        try:
            session_id = uuid.UUID(str(payload["sid"]))
        except ValueError:
            session_id = None
    return AccessTokenClaims(
        user_id=user_id,
        email=str(payload["email"]),
        amr=list(amr),
        auth_time=auth_time,
        issued_at=issued_at,
        expires_at=expires_at,
        jti=str(payload["jti"]),
        org_id=org_id,
        session_id=session_id,
        raw=payload,
    )


def access_token_ttl(settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    return int(settings.access_token_ttl_seconds)


def generate_opaque_token(nbytes: int = 32) -> str:
    """High-entropy opaque token for refresh, verification, reset and invitation flows."""
    return secrets.token_urlsafe(nbytes)


def hash_opaque_token(token: str) -> bytes:
    """SHA-256 digest stored at rest for high-entropy opaque tokens."""
    return hashlib.sha256((token or "").encode("utf-8")).digest()
