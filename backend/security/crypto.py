"""Authenticated encryption for secrets at rest (AES-256-GCM with purpose separation)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api.config import get_settings

ENC_PREFIX = "enc:v1:"
_LOCAL_DEV_ROOT = b"phishguard-local-development-key-not-for-production"


def _root_key(material: str | None) -> bytes:
    settings = get_settings()
    raw_material = (material if material is not None else settings.mfa_encryption_key) or ""
    raw_material = raw_material.strip()
    if not raw_material:
        if not settings.is_local_or_test:
            raise RuntimeError(
                "MFA_ENCRYPTION_KEY must be configured outside APP_ENV=local/test to encrypt secrets at rest."
            )
        return _LOCAL_DEV_ROOT
    try:
        decoded = base64.b64decode(raw_material, validate=True)
    except Exception:
        decoded = raw_material.encode("utf-8")
    if len(decoded) == 32:
        return decoded
    return hashlib.sha256(decoded).digest()


def derive_key(purpose: str, material: str | None = None) -> bytes:
    """Derive a 32-byte purpose-specific subkey from the configured root key."""
    return hmac.new(_root_key(material), purpose.encode("utf-8"), hashlib.sha256).digest()


def encrypt_value(plaintext: str, *, purpose: str, material: str | None = None) -> str:
    key = derive_key(purpose, material)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), purpose.encode("utf-8"))
    return ENC_PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_value(token: str, *, purpose: str, material: str | None = None) -> str:
    if not token or not token.startswith(ENC_PREFIX):
        raise ValueError("Value is not an encrypted secret.")
    key = derive_key(purpose, material)
    try:
        blob = base64.urlsafe_b64decode(token[len(ENC_PREFIX) :].encode("ascii"))
    except Exception as exc:  # pragma: no cover - malformed input
        raise ValueError("Encrypted value is malformed.") from exc
    if len(blob) < 13:
        raise ValueError("Encrypted value is malformed.")
    nonce, ciphertext = blob[:12], blob[12:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, purpose.encode("utf-8"))
    except InvalidTag as exc:
        raise ValueError("Encrypted value failed authentication.") from exc
    return plaintext.decode("utf-8")


def is_encrypted(value: str | None) -> bool:
    return bool(value) and value.startswith(ENC_PREFIX)  # type: ignore[union-attr]
