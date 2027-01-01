"""Request dependencies: database session, authentication and tenant context.

Implements docs/10 §2.3. Every org-scoped router resolves the active tenant through
``get_org_context`` (validated membership or API-key binding) and enforces permissions
through ``require_permission``. Access to an object owned by another tenant is always
reported as a plain 404 by the routers.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from api.errors import ProblemError
from database.models import (
    ApiKey,
    Organization,
    OrganizationMember,
    Role,
    User,
)
from database.models.enums import MemberStatus, OrgStatus, UserStatus
from database.session import get_sessionmaker, set_tenant_context
from security.api_keys import is_api_key, parse_api_key, verify_api_key_hash
from security.rbac import (
    ROLE_OWNER,
    sanitize_permissions,
)
from security.tokens import TokenError, decode_access_token

AuthMethod = Literal["user", "api_key"]


@dataclass(frozen=True)
class Principal:
    """Authenticated caller: an interactive user (JWT) or an organization API key."""

    user_id: uuid.UUID | None
    api_key_id: uuid.UUID | None
    org_id: uuid.UUID | None
    auth_method: AuthMethod
    auth_time: datetime | None = None
    amr: list[str] = field(default_factory=list)
    permissions: frozenset[str] = frozenset()
    email: str | None = None
    session_id: uuid.UUID | None = None
    jti: str | None = None

    @property
    def is_user(self) -> bool:
        return self.auth_method == "user"

    @property
    def is_api_key(self) -> bool:
        return self.auth_method == "api_key"


@dataclass(frozen=True)
class OrgContext:
    """Validated tenant context for an org-scoped request."""

    org_id: uuid.UUID
    user_id: uuid.UUID | None
    role: str | None
    permissions: frozenset[str]
    principal: Principal
    organization: Organization
    request_id: str | None = None
    membership: OrganizationMember | None = None

    @property
    def is_api_key(self) -> bool:
        return self.principal.auth_method == "api_key"

    @property
    def is_owner(self) -> bool:
        return self.role == ROLE_OWNER

    @property
    def can_read_all(self) -> bool:
        return "investigations.read_all" in self.permissions

    @property
    def auth_time(self) -> datetime | None:
        return self.principal.auth_time


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Request-scoped async session; commits on success and rolls back on error."""
    factory = get_sessionmaker()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


def _unauthorized(code: str = "not_authenticated", detail: str | None = None) -> ProblemError:
    return ProblemError(
        401,
        code,
        "Authentication required",
        detail or "A valid access token or API key is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization") or request.headers.get("Authorization")
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


async def _principal_from_api_key(db: AsyncSession, raw_key: str) -> Principal:
    parsed = parse_api_key(raw_key)
    if parsed is None:
        raise _unauthorized("invalid_api_key", "The API key format is invalid.")
    prefix, _ = parsed
    row = (
        await db.execute(select(ApiKey).where(ApiKey.key_prefix == prefix))
    ).scalars().first()
    if row is None:
        raise _unauthorized("invalid_api_key", "The API key is invalid.")
    try:
        matches = verify_api_key_hash(raw_key, row.key_hash)
    except RuntimeError:
        matches = False
    if not matches:
        raise _unauthorized("invalid_api_key", "The API key is invalid.")
    now = datetime.now(UTC)
    if row.revoked_at is not None:
        raise _unauthorized("api_key_revoked", "This API key has been revoked.")
    if row.expires_at is not None:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        if expires <= now:
            raise _unauthorized("api_key_expired", "This API key has expired.")
    org = (
        await db.execute(select(Organization).where(Organization.id == row.org_id))
    ).scalars().first()
    if org is None or org.status == OrgStatus.SUSPENDED.value:
        raise _unauthorized("org_access_denied", "The organization for this API key is unavailable.")
    scopes = sanitize_permissions(row.scopes)
    row.last_used_at = now
    return Principal(
        user_id=None,
        api_key_id=row.id,
        org_id=row.org_id,
        auth_method="api_key",
        auth_time=None,
        amr=[],
        permissions=scopes,
        email=None,
    )


async def _principal_from_jwt(db: AsyncSession, token: str) -> Principal:
    try:
        claims = decode_access_token(token)
    except TokenError as exc:
        if exc.code == "token_expired":
            raise _unauthorized("token_expired", "The access token has expired.") from exc
        raise _unauthorized("invalid_token", "The access token is invalid.") from exc

    user = (
        await db.execute(select(User).where(User.id == claims.user_id))
    ).scalars().first()
    if user is None:
        raise _unauthorized("invalid_token", "The access token subject no longer exists.")
    if claims.session_id is not None:
        from database.models import RefreshToken

        session_row = (
            await db.execute(select(RefreshToken).where(RefreshToken.id == claims.session_id))
        ).scalars().first()
        if session_row is None or session_row.user_id != user.id:
            raise _unauthorized("session_revoked", "The session for this access token is no longer valid.")
        # A revoked refresh family invalidates outstanding access tokens of that family.
        from sqlalchemy import func

        active_in_family = (
            await db.execute(
                select(func.count(RefreshToken.id)).where(
                    RefreshToken.family_id == session_row.family_id,
                    RefreshToken.revoked_at.is_(None),
                )
            )
        ).scalar_one()
        if not active_in_family:
            raise _unauthorized("session_revoked", "The session has been revoked.")
    if user.status != UserStatus.ACTIVE.value:
        raise _unauthorized("account_unavailable", "This account is not active.")

    rows = (
        await db.execute(
            select(OrganizationMember, Role)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(
                OrganizationMember.user_id == user.id,
                OrganizationMember.status == MemberStatus.ACTIVE.value,
            )
        )
    ).all()
    permissions: set[str] = set()
    for _member, role in rows:
        permissions.update(sanitize_permissions(role.permissions))
    return Principal(
        user_id=user.id,
        api_key_id=None,
        org_id=claims.org_id,
        auth_method="user",
        auth_time=claims.auth_time,
        amr=list(claims.amr),
        permissions=frozenset(permissions),
        email=user.email,
        session_id=claims.session_id,
        jti=claims.jti,
    )


async def get_current_principal(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Principal:
    """Resolve the caller from ``Authorization: Bearer`` (JWT or ``pgk_`` API key)."""
    cached = getattr(request.state, "principal", None)
    if isinstance(cached, Principal):
        return cached
    token = _bearer_token(request)
    if not token:
        raise _unauthorized()
    if is_api_key(token):
        principal = await _principal_from_api_key(db, token)
    else:
        principal = await _principal_from_jwt(db, token)
    request.state.principal = principal
    return principal


async def get_optional_principal(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Principal | None:
    """Like ``get_current_principal`` but returns None instead of raising (SSE auth helpers)."""
    try:
        return await get_current_principal(request, db)
    except ProblemError:
        return None


async def resolve_org_context(
    db: AsyncSession,
    principal: Principal,
    org_id: uuid.UUID,
    *,
    request_id: str | None = None,
) -> OrgContext:
    """Validate active membership / API-key binding and set PostgreSQL tenant context."""
    org = (
        await db.execute(select(Organization).where(Organization.id == org_id))
    ).scalars().first()
    if org is None:
        # Never reveal whether an organization exists in another tenant.
        raise ProblemError(
            403,
            "org_access_denied",
            "Organization access denied",
            "You do not have access to this organization.",
        )
    if org.status == OrgStatus.SUSPENDED.value:
        raise ProblemError(403, "org_access_denied", "Organization access denied", "This organization is suspended.")

    if principal.auth_method == "api_key":
        if principal.org_id != org_id or principal.api_key_id is None:
            raise ProblemError(
                403,
                "org_access_denied",
                "Organization access denied",
                "This API key is not valid for the requested organization.",
            )
        await set_tenant_context(db, org_id, None, request_id)
        return OrgContext(
            org_id=org_id,
            user_id=None,
            role=None,
            permissions=principal.permissions,
            principal=principal,
            organization=org,
            request_id=request_id,
        )

    user_id = principal.user_id
    if user_id is None:
        raise ProblemError(403, "org_access_denied", "Organization access denied", "No active membership in this organization.")
    row = (
        await db.execute(
            select(OrganizationMember, Role)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(
                OrganizationMember.org_id == org_id,
                OrganizationMember.user_id == user_id,
            )
        )
    ).first()
    if row is None or row[0].status != MemberStatus.ACTIVE.value:
        raise ProblemError(
            403,
            "org_access_denied",
            "Organization access denied",
            "You are not an active member of this organization.",
        )
    membership, role = row
    await set_tenant_context(db, org_id, user_id, request_id)
    return OrgContext(
        org_id=org_id,
        user_id=user_id,
        role=role.key,
        permissions=sanitize_permissions(role.permissions),
        principal=principal,
        organization=org,
        request_id=request_id,
        membership=membership,
    )


async def get_org_context(
    principal: Principal = Depends(get_current_principal),
    x_organization_id: uuid.UUID = Header(..., alias="X-Organization-Id"),
    db: AsyncSession = Depends(get_db),
    request: Request = None,  # type: ignore[assignment]
) -> OrgContext:
    """Tenant context for org-scoped routes (requires ``X-Organization-Id``)."""
    request_id = getattr(getattr(request, "state", None), "request_id", None) if request else None
    return await resolve_org_context(db, principal, x_organization_id, request_id=request_id)


def require_permission(*permissions: str) -> Callable[..., Coroutine[Any, Any, OrgContext]]:
    """Dependency factory: caller must hold every listed permission in the active org."""
    required = tuple(permissions)

    async def _checker(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        missing = [perm for perm in required if perm not in ctx.permissions]
        if missing:
            raise ProblemError(
                403,
                "insufficient_permission",
                "Insufficient permissions",
                "This action requires permission: " + ", ".join(missing) + ".",
            )
        return ctx

    _checker.__name__ = "require_" + "_and_".join(p.replace(".", "_") for p in required)
    return _checker


def require_any_permission(*permissions: str) -> Callable[..., Coroutine[Any, Any, OrgContext]]:
    """Dependency factory: caller must hold at least one of the listed permissions."""
    any_of = tuple(permissions)

    async def _checker(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        if not any(perm in ctx.permissions for perm in any_of):
            raise ProblemError(
                403,
                "insufficient_permission",
                "Insufficient permissions",
                "This action requires one of: " + ", ".join(any_of) + ".",
            )
        return ctx

    _checker.__name__ = "require_any_" + "_or_".join(p.replace(".", "_") for p in any_of)
    return _checker


def require_user_principal(principal: Principal = Depends(get_current_principal)) -> Principal:
    """Ensure the caller is an interactive user session (never an API key)."""
    if principal.auth_method != "user" or principal.user_id is None:
        raise ProblemError(
            403,
            "user_session_required",
            "Interactive user session required",
            "This action cannot be performed with an API key.",
        )
    return principal


def require_fresh_auth(principal: Principal, *, max_age_seconds: int | None = None) -> None:
    """Enforce recent step-up authentication for sensitive actions."""
    from security.rbac import STEP_UP_MAX_AGE_SECONDS

    limit = int(max_age_seconds or STEP_UP_MAX_AGE_SECONDS)
    if principal.auth_method != "user" or principal.auth_time is None:
        raise ProblemError(
            403,
            "step_up_required",
            "Step-up authentication required",
            "Confirm your password and MFA factor to continue.",
        )
    auth_time = principal.auth_time
    if auth_time.tzinfo is None:
        auth_time = auth_time.replace(tzinfo=UTC)
    age = (datetime.now(UTC) - auth_time).total_seconds()
    if age > limit:
        raise ProblemError(
            403,
            "step_up_required",
            "Step-up authentication required",
            "Recent authentication is required for this action. Please verify again.",
        )


def enforce_step_up(ctx: OrgContext, *, destructive: bool = False) -> None:
    """Check step-up freshness using either the principal's auth_time or (local/test) dev mode."""
    settings = get_settings()
    if not destructive:
        return
    if ctx.is_api_key:
        raise ProblemError(403, "approval_forbidden", "Not permitted", "API keys cannot approve destructive actions.")
    if settings.is_local_or_test:
        # Local/test still requires a user session, but does not require a recent step-up.
        return
    require_fresh_auth(ctx.principal)


async def get_membership_role(
    db: AsyncSession, org_id: uuid.UUID, user_id: uuid.UUID
) -> tuple[OrganizationMember, Role] | None:
    return (
        await db.execute(
            select(OrganizationMember, Role)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(OrganizationMember.org_id == org_id, OrganizationMember.user_id == user_id)
        )
    ).first()


def client_ip(request: Request | None, settings: Settings | None = None) -> str | None:
    from services.audit import client_ip as _client_ip

    return _client_ip(request, settings)


__all__ = [
    "OrgContext",
    "Principal",
    "enforce_step_up",
    "get_current_principal",
    "get_db",
    "get_optional_principal",
    "get_org_context",
    "require_fresh_auth",
    "require_permission",
    "require_user_principal",
    "resolve_org_context",
]
