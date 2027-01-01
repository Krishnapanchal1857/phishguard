"""Authentication service: registration, sessions, MFA, step-up and password reset."""

from __future__ import annotations

import secrets
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from api.errors import ProblemError
from database.base import utcnow
from database.models import (
    EmailVerificationToken,
    Organization,
    OrganizationMember,
    PasswordResetToken,
    RefreshToken,
    Role,
    User,
)
from database.session import set_tenant_context
from schemas.auth import DEFAULT_NOTIFICATION_PREFERENCES
from security.mfa import (
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_current_totp,  # noqa: F401  (re-exported helper for local tooling)
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    totp_provisioning_uri,
    verify_recovery_code,
    verify_totp,
)
from security.passwords import (
    burn_password_verification,
    hash_password,
    validate_password_strength,
    verify_password,
)
from security.rate_limit import get_rate_limiter
from security.rbac import (
    PRIVILEGED_MFA_ROLES,
    role_definitions,
    sanitize_permissions,
)
from security.redaction import redact_email
from security.tokens import (
    create_access_token,
    generate_opaque_token,
    hash_opaque_token,
)
from services.audit import record_audit, request_id_from, request_ip_hash
from services.notifications import (
    send_password_changed_email,
    send_password_reset_email,
    send_verification_email,
)

ROLE_OWNER = "owner"


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def utcnow_aware() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def default_org_settings(settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or get_settings()
    return {
        "timezone": settings.default_timezone or "UTC",
        "retention": {
            "raw_artifact_days": settings.retention_raw_artifact_days,
            "evidence_days": settings.retention_evidence_days,
            "agent_execution_days": settings.retention_agent_execution_days,
            "scan_history_days": settings.retention_scan_history_days,
            "approval_action_days": settings.retention_approval_action_days,
            "audit_log_days": settings.retention_audit_log_days,
            "notification_days": settings.retention_notification_days,
            "campaign_days": settings.retention_campaign_days,
        },
        "notification_defaults": dict(DEFAULT_NOTIFICATION_PREFERENCES),
        "llm_content_policy": "redacted_metadata_only",
    }


def slugify(value: str, *, fallback: str = "workspace") -> str:
    normalized = unicodedata.normalize("NFKD", value or "").encode("ascii", "ignore").decode("ascii")
    chars = [ch.lower() if ch.isalnum() else "-" for ch in normalized]
    slug = "".join(chars)
    while "--" in slug:
        slug = slug.replace("--", "-")
    slug = slug.strip("-")[:48].strip("-")
    return slug or fallback


async def _unique_org_slug(db: AsyncSession, name: str) -> str:
    base = slugify(name)
    for _ in range(6):
        candidate = f"{base}-{secrets.token_hex(3)}"
        exists = (
            await db.execute(select(Organization.id).where(Organization.slug == candidate))
        ).scalar_one_or_none()
        if exists is None:
            return candidate
    return f"{base[:36]}-{uuid.uuid4().hex[:10]}"


async def get_role(db: AsyncSession, key: str) -> Role:
    """Fetch a system role, creating it from the in-code matrix if missing (defensive)."""
    role = (await db.execute(select(Role).where(Role.key == key))).scalars().first()
    if role is not None:
        return role
    definition = next((d for d in role_definitions() if d["key"] == key), None)
    if definition is None:
        raise ProblemError(400, "invalid_role", "Invalid role", f"Unknown role: {key}")
    role = Role(
        key=str(definition["key"]),
        name=str(definition["name"]),
        permissions=list(definition["permissions"]),  # type: ignore[arg-type]
        is_system=True,
    )
    db.add(role)
    await db.flush()
    return role


async def find_user_by_email(db: AsyncSession, email: str) -> User | None:
    normalized = normalize_email(email)
    if not normalized:
        return None
    result = await db.execute(select(User).where(func.lower(User.email) == normalized))
    return result.scalars().first()


async def _find_active_membership(
    db: AsyncSession, user_id: uuid.UUID
) -> tuple[Organization, OrganizationMember] | None:
    rows = (
        await db.execute(
            select(Organization, OrganizationMember)
            .join(OrganizationMember, OrganizationMember.org_id == Organization.id)
            .where(
                OrganizationMember.user_id == user_id,
                OrganizationMember.status == "active",
                Organization.deleted_at.is_(None),
                Organization.status.in_(("active", "pending_deletion")),
            )
            .order_by(Organization.created_at.asc())
        )
    ).all()
    if not rows:
        return None
    row = rows[0]
    return row[0], row[1]


async def create_personal_organization(
    db: AsyncSession, user: User, *, name: str | None = None, request: Request | None = None
) -> tuple[Organization, OrganizationMember]:
    settings = get_settings()
    display = (name or "").strip() or f"{user.full_name or user.email.split('@')[0]}'s Workspace"
    org_id = uuid.uuid4()
    org = Organization(
        id=org_id,
        name=display[:200],
        slug=await _unique_org_slug(db, display),
        plan="free",
        status="active",
        settings=default_org_settings(settings),
    )
    # Set the transaction-local tenant context to the new org before writing tenant rows (PostgreSQL RLS).
    await set_tenant_context(db, org_id, user.id, request_id_from(request))
    db.add(org)
    await db.flush()
    owner = await get_role(db, ROLE_OWNER)
    membership = OrganizationMember(
        org_id=org_id,
        user_id=user.id,
        role_id=owner.id,
        status="active",
        joined_at=utcnow(),
    )
    db.add(membership)
    await db.flush()
    record_audit(
        db,
        org_id=org_id,
        actor_type="user",
        actor_id=user.id,
        action="organization.created",
        resource_type="organization",
        resource_id=org_id,
        metadata={"name": org.name, "slug": org.slug},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return org, membership


# ---------------------------------------------------------------------------
# Registration and email verification
# ---------------------------------------------------------------------------


async def register_user(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    full_name: str,
    organization_name: str | None = None,
    request: Request | None = None,
    settings: Settings | None = None,
) -> tuple[User, str]:
    settings = settings or get_settings()
    normalized_email = normalize_email(email)
    existing = await find_user_by_email(db, normalized_email)
    if existing is not None:
        raise ProblemError(
            409,
            "email_already_registered",
            "Email already registered",
            "An account with this email address already exists.",
        )
    issues = validate_password_strength(password)
    if issues:
        raise ProblemError(
            422,
            "validation_error",
            "Request validation failed",
            "One or more request fields are invalid.",
            errors=[{"field": "password", "code": "password_policy", "message": issue} for issue in issues],
        )
    preferences: dict[str, Any] = {"notifications": dict(DEFAULT_NOTIFICATION_PREFERENCES)}
    auto_verify = settings.normalized_env in {"local", "development", "dev"}
    if not auto_verify and organization_name and organization_name.strip():
        preferences["pending_organization_name"] = organization_name.strip()[:200]
    now = utcnow()
    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        full_name=full_name.strip(),
        status="active",
        email_verified_at=now if auto_verify else None,
        preferences=preferences,
    )
    db.add(user)
    await db.flush()

    token = generate_opaque_token()
    if auto_verify:
        await create_personal_organization(db, user, name=organization_name, request=request)
    else:
        db.add(
            EmailVerificationToken(
                user_id=user.id,
                token_hash=hash_opaque_token(token),
                expires_at=now + timedelta(hours=max(1, settings.verification_token_ttl_hours)),
            )
        )
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": redact_email(normalized_email), "auto_verified": auto_verify},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    if not auto_verify:
        await send_verification_email(
            to=normalized_email,
            token=token,
            expires_hours=settings.verification_token_ttl_hours,
            settings=settings,
        )
    await db.flush()
    return user, token


async def resend_verification_email(
    db: AsyncSession, *, email: str, request: Request | None = None, settings: Settings | None = None
) -> None:
    """Issue a fresh verification token when the account exists and is unverified.

    The caller always returns the same generic response regardless of the outcome.
    """
    settings = settings or get_settings()
    user = await find_user_by_email(db, email)
    if user is None or user.status != "active" or user.email_verified_at is not None:
        return
    now = utcnow()
    await db.execute(
        update(EmailVerificationToken)
        .where(EmailVerificationToken.user_id == user.id, EmailVerificationToken.used_at.is_(None))
        .values(used_at=now)
    )
    token = generate_opaque_token()
    db.add(
        EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_opaque_token(token),
            expires_at=now + timedelta(hours=max(1, settings.verification_token_ttl_hours)),
        )
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.verification_resent",
        resource_type="user",
        resource_id=user.id,
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await send_verification_email(
        to=user.email,
        token=token,
        expires_hours=settings.verification_token_ttl_hours,
        settings=settings,
    )
    await db.flush()


async def verify_email(
    db: AsyncSession, *, token: str, request: Request | None = None, settings: Settings | None = None
) -> tuple[User, Organization, OrganizationMember, RefreshToken, str]:
    settings = settings or get_settings()
    now = utcnow()
    record = (
        await db.execute(
            select(EmailVerificationToken).where(
                EmailVerificationToken.token_hash == hash_opaque_token(token)
            )
        )
    ).scalars().first()
    if record is None or record.used_at is not None or _as_utc(record.expires_at) <= now:
        raise ProblemError(
            400,
            "invalid_or_expired_token",
            "Invalid or expired token",
            "The email verification token is invalid, already used, or has expired.",
        )
    user = await db.get(User, record.user_id)
    if user is None or user.status != "active":
        raise ProblemError(
            400,
            "invalid_or_expired_token",
            "Invalid or expired token",
            "The email verification token is invalid, already used, or has expired.",
        )
    record.used_at = now
    first_verification = user.email_verified_at is None
    if first_verification:
        user.email_verified_at = now

    existing = await _find_active_membership(db, user.id)
    if existing is None:
        pending_name = None
        if isinstance(user.preferences, dict):
            pending_name = user.preferences.get("pending_organization_name")
            if pending_name:
                prefs = dict(user.preferences)
                prefs.pop("pending_organization_name", None)
                user.preferences = prefs
        org, membership = await create_personal_organization(db, user, name=pending_name, request=request)
    else:
        org, membership = existing

    refresh_row, raw_refresh = await create_refresh_session(
        db,
        user=user,
        auth_time=now,
        amr=["pwd"],
        user_agent=request.headers.get("user-agent") if request is not None else None,
        ip_hash=request_ip_hash(request),
        settings=settings,
    )
    record_audit(
        db,
        org_id=org.id,
        actor_type="user",
        actor_id=user.id,
        action="auth.email_verified",
        resource_type="user",
        resource_id=user.id,
        metadata={"first_verification": first_verification},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return user, org, membership, refresh_row, raw_refresh


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


# ---------------------------------------------------------------------------
# Refresh sessions
# ---------------------------------------------------------------------------


async def create_refresh_session(
    db: AsyncSession,
    *,
    user: User,
    auth_time: datetime,
    amr: list[str],
    user_agent: str | None = None,
    ip_hash: str | None = None,
    family_id: uuid.UUID | None = None,
    expires_at: datetime | None = None,
    settings: Settings | None = None,
) -> tuple[RefreshToken, str]:
    settings = settings or get_settings()
    now = utcnow()
    raw = generate_opaque_token(48)
    row = RefreshToken(
        user_id=user.id,
        token_hash=hash_opaque_token(raw),
        family_id=family_id or uuid.uuid4(),
        auth_time=auth_time,
        amr=list(amr),
        expires_at=expires_at or (now + timedelta(days=max(1, settings.refresh_token_ttl_days))),
        user_agent=(user_agent or "")[:300] or None,
        ip_hash=ip_hash,
        last_used_at=now,
    )
    db.add(row)
    await db.flush()
    return row, raw


async def _revoke_family(db: AsyncSession, family_id: uuid.UUID, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


async def revoke_all_user_sessions(db: AsyncSession, user_id: uuid.UUID) -> None:
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


async def rotate_refresh_token(
    db: AsyncSession,
    *,
    raw_token: str | None,
    request: Request | None = None,
    settings: Settings | None = None,
) -> tuple[User, RefreshToken, str]:
    """Rotate a refresh token; reuse of a revoked token revokes the whole family."""
    settings = settings or get_settings()
    if not raw_token:
        raise ProblemError(
            401, "refresh_token_missing", "Refresh token missing", "A valid refresh session cookie is required."
        )
    now = utcnow()
    row = (
        await db.execute(select(RefreshToken).where(RefreshToken.token_hash == hash_opaque_token(raw_token)))
    ).scalars().first()
    if row is None:
        raise ProblemError(401, "invalid_refresh_token", "Invalid refresh token", "The refresh session is invalid.")

    if row.revoked_at is not None:
        # Reuse detection: a previously rotated/revoked token was replayed. Burn the family.
        await _revoke_family(db, row.family_id, now=now)
        user = await db.get(User, row.user_id)
        record_audit(
            db,
            actor_type="user",
            actor_id=row.user_id,
            action="auth.refresh_reuse_detected",
            resource_type="refresh_session",
            resource_id=row.family_id,
            metadata={"family_revoked": True, "email": redact_email(user.email) if user else None},
            request_id=request_id_from(request),
            ip_hash=request_ip_hash(request),
        )
        await db.commit()
        raise ProblemError(
            401,
            "refresh_token_reused",
            "Refresh token reuse detected",
            "This refresh token was already used or revoked. All sessions in this family were revoked; sign in again.",
        )

    if _as_utc(row.expires_at) <= now:
        raise ProblemError(
            401, "refresh_token_expired", "Refresh session expired", "The refresh session has expired; sign in again."
        )
    user = await db.get(User, row.user_id)
    if user is None or user.status != "active":
        await _revoke_family(db, row.family_id, now=now)
        raise ProblemError(401, "invalid_refresh_token", "Invalid refresh token", "The refresh session is invalid.")

    row.revoked_at = now
    row.last_used_at = now
    new_row, new_raw = await create_refresh_session(
        db,
        user=user,
        auth_time=row.auth_time,
        amr=list(row.amr or []),
        user_agent=request.headers.get("user-agent") if request is not None else row.user_agent,
        ip_hash=request_ip_hash(request) or row.ip_hash,
        family_id=row.family_id,
        expires_at=row.expires_at,
        settings=settings,
    )
    await db.flush()
    return user, new_row, new_raw


async def revoke_refresh_by_token(db: AsyncSession, raw_token: str | None) -> bool:
    if not raw_token:
        return False
    row = (
        await db.execute(select(RefreshToken).where(RefreshToken.token_hash == hash_opaque_token(raw_token)))
    ).scalars().first()
    if row is None:
        return False
    await _revoke_family(db, row.family_id)
    return True


async def revoke_session_family(
    db: AsyncSession, *, family_id: uuid.UUID, user_id: uuid.UUID | None = None
) -> bool:
    stmt = select(RefreshToken.id).where(RefreshToken.family_id == family_id)
    if user_id is not None:
        stmt = stmt.where(RefreshToken.user_id == user_id)
    if (await db.execute(stmt.limit(1))).scalar_one_or_none() is None:
        return False
    await _revoke_family(db, family_id)
    return True


# ---------------------------------------------------------------------------
# Login, MFA and step-up
# ---------------------------------------------------------------------------


def _verify_user_mfa_code(user: User, code: str | None) -> tuple[bool, str]:
    """Verify a TOTP or single-use recovery code. Consumes recovery codes on success."""
    if not code or not user.mfa_secret_enc:
        return False, ""
    secret = decrypt_mfa_secret(user.mfa_secret_enc)
    if secret and verify_totp(secret, code):
        return True, "totp"
    hashes = list(user.mfa_recovery_hashes or [])
    index = verify_recovery_code(code, hashes)
    if index is not None:
        hashes.pop(index)
        user.mfa_recovery_hashes = hashes
        return True, "recovery"
    return False, ""


async def authenticate_user(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    totp_code: str | None = None,
    request: Request | None = None,
    settings: Settings | None = None,
) -> tuple[User, list[str], datetime]:
    settings = settings or get_settings()
    normalized_email = normalize_email(email)
    limiter = get_rate_limiter()
    throttle_key = f"loginfail:{normalized_email}"
    window = max(60, int(settings.login_failed_account_window_seconds))
    limit = max(3, int(settings.login_failed_account_limit))
    attempt = await limiter.hit(throttle_key, limit, window)
    if not attempt.allowed:
        raise ProblemError(
            429,
            "too_many_login_attempts",
            "Too many sign-in attempts",
            "Too many failed sign-in attempts for this account. Try again later.",
            headers={"Retry-After": str(attempt.retry_after)},
        )

    user = await find_user_by_email(db, normalized_email)
    if user is None:
        burn_password_verification(password)
        raise ProblemError(401, "invalid_credentials", "Invalid credentials", "Invalid email or password.")
    if not verify_password(user.password_hash, password):
        raise ProblemError(401, "invalid_credentials", "Invalid credentials", "Invalid email or password.")
    if user.status != "active":
        raise ProblemError(403, "account_disabled", "Account disabled", "This account is not active.")
    if user.email_verified_at is None:
        raise ProblemError(
            403, "email_not_verified", "Email not verified", "Verify your email address before signing in."
        )

    amr = ["pwd"]
    if user.mfa_enabled_at is not None:
        if not totp_code:
            raise ProblemError(
                403,
                "mfa_required",
                "Multi-factor authentication required",
                "Provide a TOTP code or a recovery code as totp_code.",
            )
        ok, method = _verify_user_mfa_code(user, totp_code)
        if not ok:
            raise ProblemError(401, "invalid_mfa_code", "Invalid MFA code", "The multi-factor authentication code is invalid.")
        amr.append("recovery" if method == "recovery" else "otp")

    # Successful sign-in clears the per-account failure counter.
    limiter.reset_key(throttle_key)
    now = utcnow()
    user.last_login_at = now
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        metadata={"amr": amr, "email": redact_email(user.email)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return user, amr, now


async def begin_mfa_enrollment(
    db: AsyncSession, user: User, *, request: Request | None = None
) -> tuple[str, list[str]]:
    if user.mfa_enabled_at is not None:
        raise ProblemError(
            409,
            "mfa_already_enabled",
            "MFA already enabled",
            "MFA is already active for this account; re-enrollment is not permitted while enabled.",
        )
    secret = generate_totp_secret()
    codes = generate_recovery_codes(8)
    user.mfa_secret_enc = encrypt_mfa_secret(secret)
    user.mfa_recovery_hashes = [hash_recovery_code(code) for code in codes]
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.mfa_enrollment_started",
        resource_type="user",
        resource_id=user.id,
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return totp_provisioning_uri(secret, user.email), codes


async def verify_mfa_code(
    db: AsyncSession, user: User, code: str, *, request: Request | None = None
) -> str:
    if not user.mfa_secret_enc:
        raise ProblemError(
            409, "mfa_not_enrolled", "MFA not enrolled", "Start MFA enrollment before verifying a code."
        )
    was_enabled = user.mfa_enabled_at is not None
    ok, method = _verify_user_mfa_code(user, code)
    if not ok:
        raise ProblemError(
            401, "invalid_mfa_code", "Invalid MFA code", "The multi-factor authentication code is invalid."
        )
    if not was_enabled:
        user.mfa_enabled_at = utcnow()
        action = "auth.mfa_enabled"
    else:
        action = "auth.mfa_verified"
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action=action,
        resource_type="user",
        resource_id=user.id,
        metadata={"method": method if method == "recovery" else "totp"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return method


async def user_has_privileged_role(db: AsyncSession, user_id: uuid.UUID) -> bool:
    rows = (
        await db.execute(
            select(Role.key)
            .join(OrganizationMember, OrganizationMember.role_id == Role.id)
            .join(Organization, Organization.id == OrganizationMember.org_id)
            .where(
                OrganizationMember.user_id == user_id,
                OrganizationMember.status == "active",
                Organization.status == "active",
                Organization.deleted_at.is_(None),
            )
        )
    ).scalars().all()
    return any(key in PRIVILEGED_MFA_ROLES for key in rows)


async def step_up(
    db: AsyncSession,
    user: User,
    *,
    password: str,
    mfa_factor: str | None = None,
    code: str | None = None,
    session_id: uuid.UUID | None = None,
    request: Request | None = None,
    settings: Settings | None = None,
) -> tuple[str, datetime, list[str]]:
    settings = settings or get_settings()
    if not verify_password(user.password_hash, password):
        raise ProblemError(401, "invalid_credentials", "Invalid credentials", "Invalid email or password.")
    if user.status != "active":
        raise ProblemError(403, "account_disabled", "Account disabled", "This account is not active.")
    if settings.privileged_mfa_required and user.mfa_enabled_at is None:
        if await user_has_privileged_role(db, user.id):
            raise ProblemError(
                403,
                "mfa_enrollment_required",
                "MFA enrollment required",
                "Privileged roles must enroll MFA before completing step-up authentication.",
            )

    amr = ["pwd"]
    if user.mfa_enabled_at is not None:
        factor = (mfa_factor or "totp").strip().lower()
        if factor == "webauthn":
            raise ProblemError(
                400,
                "unsupported_mfa_factor",
                "Unsupported MFA factor",
                "WebAuthn is not configured for this account; use TOTP or a recovery code.",
            )
        if factor not in {"totp", "recovery", "otp"}:
            raise ProblemError(
                400,
                "invalid_mfa_factor",
                "Invalid MFA factor",
                "mfa_factor must be 'totp' or 'recovery'.",
            )
        if not code:
            raise ProblemError(
                403,
                "mfa_required",
                "Multi-factor authentication required",
                "Provide the enrolled MFA code in the 'code' field (with mfa_factor 'totp' or 'recovery').",
            )
        ok, method = _verify_user_mfa_code(user, code)
        if not ok:
            raise ProblemError(
                401, "invalid_mfa_code", "Invalid MFA code", "The multi-factor authentication code is invalid."
            )
        amr.append("recovery" if method == "recovery" else "otp")

    now = utcnow()
    token = create_access_token(
        user.id,
        user.email,
        amr=amr,
        auth_time=now,
        session_id=session_id,
        settings=settings,
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.step_up",
        resource_type="user",
        resource_id=user.id,
        metadata={"amr": amr, "email": redact_email(user.email)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return token, now, amr


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------


async def forgot_password(
    db: AsyncSession,
    *,
    email: str,
    request: Request | None = None,
    settings: Settings | None = None,
) -> None:
    """Create a reset token and email it when the account exists. Caller always returns 202."""
    settings = settings or get_settings()
    user = await find_user_by_email(db, email)
    if user is None or user.status != "active":
        return
    now = utcnow()
    await db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    token = generate_opaque_token()
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_opaque_token(token),
            expires_at=now + timedelta(minutes=max(5, settings.password_reset_ttl_minutes)),
        )
    )
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.password_reset_requested",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": redact_email(user.email)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await send_password_reset_email(
        to=user.email, token=token, expires_minutes=settings.password_reset_ttl_minutes, settings=settings
    )
    await db.flush()


async def reset_password(
    db: AsyncSession,
    *,
    token: str,
    new_password: str,
    request: Request | None = None,
    settings: Settings | None = None,
) -> User:
    settings = settings or get_settings()
    issues = validate_password_strength(new_password)
    if issues:
        raise ProblemError(
            422,
            "validation_error",
            "Request validation failed",
            "One or more request fields are invalid.",
            errors=[{"field": "new_password", "code": "password_policy", "message": issue} for issue in issues],
        )
    now = utcnow()
    record = (
        await db.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_opaque_token(token))
        )
    ).scalars().first()
    if record is None or record.used_at is not None or _as_utc(record.expires_at) <= now:
        raise ProblemError(
            400,
            "invalid_or_expired_token",
            "Invalid or expired token",
            "The password reset token is invalid, already used, or has expired.",
        )
    user = await db.get(User, record.user_id)
    if user is None or user.status != "active":
        raise ProblemError(
            400,
            "invalid_or_expired_token",
            "Invalid or expired token",
            "The password reset token is invalid, already used, or has expired.",
        )
    user.password_hash = hash_password(new_password)
    record.used_at = now
    await db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.id != record.id,
        )
        .values(used_at=now)
    )
    await revoke_all_user_sessions(db, user.id)
    record_audit(
        db,
        actor_type="user",
        actor_id=user.id,
        action="auth.password_reset",
        resource_type="user",
        resource_id=user.id,
        metadata={"sessions_revoked": True, "email": redact_email(user.email)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await send_password_changed_email(to=user.email, settings=settings)
    await db.flush()
    return user


async def list_user_organizations(
    db: AsyncSession, user_id: uuid.UUID
) -> list[tuple[Organization, OrganizationMember, Role]]:
    rows = (
        await db.execute(
            select(Organization, OrganizationMember, Role)
            .join(OrganizationMember, OrganizationMember.org_id == Organization.id)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(
                OrganizationMember.user_id == user_id,
                OrganizationMember.status == "active",
                Organization.deleted_at.is_(None),
                Organization.status.in_(("active", "pending_deletion")),
            )
            .order_by(Organization.created_at.asc())
        )
    ).all()
    return [(row[0], row[1], row[2]) for row in rows]


async def build_organization_summaries(
    db: AsyncSession, user_id: uuid.UUID
) -> list[dict[str, Any]]:
    result = []
    for org, _member, role in await list_user_organizations(db, user_id):
        result.append(
            {
                "id": org.id,
                "name": org.name,
                "slug": org.slug,
                "role": role.key,
                "plan": org.plan,
                "status": org.status,
                "joined_at": _member.joined_at,
            }
        )
    return result


async def organization_role_map(role: Role) -> frozenset[str]:
    from security.rbac import permissions_for_role

    return sanitize_permissions(role.permissions) | permissions_for_role(role.key)


__all__ = [
    "authenticate_user",
    "begin_mfa_enrollment",
    "build_organization_summaries",
    "create_personal_organization",
    "create_refresh_session",
    "default_org_settings",
    "find_user_by_email",
    "forgot_password",
    "get_role",
    "normalize_email",
    "register_user",
    "resend_verification_email",
    "reset_password",
    "revoke_all_user_sessions",
    "revoke_refresh_by_token",
    "revoke_session_family",
    "rotate_refresh_token",
    "slugify",
    "step_up",
    "user_has_privileged_role",
    "verify_email",
    "verify_mfa_code",
]
