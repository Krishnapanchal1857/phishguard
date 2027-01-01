"""Argon2id password hashing with optional server-side pepper (HMAC-SHA-256 pre-hash)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from api.config import get_settings

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256


@lru_cache(maxsize=8)
def _build_hasher(time_cost: int, memory_cost: int, parallelism: int) -> PasswordHasher:
    return PasswordHasher(
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def get_password_hasher() -> PasswordHasher:
    settings = get_settings()
    return _build_hasher(settings.argon2_time_cost, settings.argon2_memory_cost_kib, settings.argon2_parallelism)


def _apply_pepper(password: str, pepper: str | None) -> str:
    if not pepper:
        return password
    digest = hmac.new(pepper.encode("utf-8"), password.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def hash_password(password: str, pepper: str | None = None) -> str:
    """Hash a password with Argon2id, optionally keyed with a server-side pepper."""
    if pepper is None:
        pepper = get_settings().password_pepper
    return get_password_hasher().hash(_apply_pepper(password, pepper))


def verify_password(password_hash: str | None, password: str | None, pepper: str | None = None) -> bool:
    if not password_hash or password is None:
        return False
    if pepper is None:
        pepper = get_settings().password_pepper
    try:
        return bool(get_password_hasher().verify(password_hash, _apply_pepper(password, pepper)))
    except (VerifyMismatchError, InvalidHashError, VerificationError, ValueError, TypeError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return bool(get_password_hasher().check_needs_rehash(password_hash))
    except (InvalidHashError, ValueError):
        return True


@lru_cache(maxsize=4)
def dummy_password_hash(pepper: str) -> str:
    """A real Argon2id hash used to equalize timing for unknown accounts."""
    return hash_password(secrets.token_urlsafe(32), pepper)


def burn_password_verification(password: str | None = None) -> None:
    """Perform a throwaway verification so unknown-account logins cost similar time."""
    verify_password(dummy_password_hash(get_settings().password_pepper), password or "invalid-password")


def validate_password_strength(password: str) -> list[str]:
    """Return a list of human-readable policy violations (empty means acceptable)."""
    issues: list[str] = []
    if not isinstance(password, str):
        return ["Password must be a string."]
    if len(password) < MIN_PASSWORD_LENGTH:
        issues.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        issues.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters long.")
    if password.strip() == "":
        issues.append("Password must not be blank.")
    return issues
