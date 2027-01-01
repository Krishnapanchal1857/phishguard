"""TOTP MFA helpers: encrypted shared secrets, provisioning URIs and recovery codes."""

from __future__ import annotations

import secrets
import string

import pyotp

from security.crypto import decrypt_value, encrypt_value
from security.passwords import hash_password, verify_password

MFA_PURPOSE = "mfa-secret"
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ISSUER = "PhishGuard AI"


def generate_totp_secret() -> str:
    return pyotp.random_base32(length=32)


def totp_provisioning_uri(secret: str, account_email: str, issuer: str = ISSUER) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_email, issuer_name=issuer)


def generate_current_totp(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def verify_totp(secret: str, code: str | None, valid_window: int = 1) -> bool:
    if not secret or not code:
        return False
    cleaned = "".join(ch for ch in str(code).strip() if ch.isdigit())
    if len(cleaned) != 6:
        return False
    try:
        return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=valid_window))
    except Exception:
        return False


def encrypt_mfa_secret(secret: str) -> str:
    return encrypt_value(secret, purpose=MFA_PURPOSE)


def decrypt_mfa_secret(token: str | None) -> str | None:
    if not token:
        return None
    try:
        return decrypt_value(token, purpose=MFA_PURPOSE)
    except ValueError:
        return None


def generate_recovery_codes(count: int = 8) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in str(code).upper() if ch in string.ascii_uppercase + string.digits)


def hash_recovery_code(code: str) -> str:
    return hash_password(normalize_recovery_code(code))


def looks_like_recovery_code(code: str) -> bool:
    normalized = normalize_recovery_code(code)
    return len(normalized) == 8 and not str(code).strip().isdigit()


def verify_recovery_code(code: str, hashes: list[str]) -> int | None:
    """Return the index of the matching recovery-code hash (single use), or None."""
    normalized = normalize_recovery_code(code)
    if len(normalized) != 8:
        return None
    for index, stored in enumerate(hashes or []):
        if verify_password(stored, normalized):
            return index
    return None
