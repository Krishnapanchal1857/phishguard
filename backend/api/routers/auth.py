"""Authentication endpoints (docs/05 §3)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from api.deps import get_current_principal, get_db, require_user_principal
from api.errors import ProblemError
from database.models import OrganizationMember, RefreshToken, Role, User
from schemas.auth import (
    AuthResponse,
    ForgotPasswordRequest,
    LoginRequest,
    MfaEnrollResponse,
    MfaVerifyRequest,
    OrganizationSummary,
    RefreshResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionListResponse,
    SessionOut,
    StepUpRequest,
    StepUpResponse,
    UserPublic,
    VerifyEmailRequest,
    VerifyEmailResponse,
    VerifyEmailResponse as _VerifyEmailResponse,
)
from services import auth as auth_service
from services.audit import client_ip, record_audit, request_id_from
from security.rate_limit import get_rate_limiter
from security.tokens import create_access_token

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE_NAME = "pg_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        status=user.status,
        email_verified=user.email_verified_at is not None,
        mfa_enabled=user.mfa_enabled_at is not None,
    )


def org_summary(org, role_key: str) -> OrganizationSummary:
    return OrganizationSummary(id=org.id, name=org.name, slug=org.slug, role=role_key)


async def _rate_limit(request: Request, bucket: str, limit: int, window_seconds: int = 60) -> None:
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return
    ip = client_ip(request) or "unknown"
    limiter = get_rate_limiter()
    result = await limiter.hit(f"{bucket}:{ip}", max(1, int(limit)), window_seconds)
    if not result.allowed:
        raise ProblemError(
            429,
            "rate_limited",
            "Too many requests",
            "Too many requests were made. Try again shortly.",
            headers={"Retry-After": str(max(1, result.retry_after))},
        )


def _set_refresh_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    max_age = max(1, int(settings.refresh_token_ttl_days)) * 86400
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path=REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


async def _organizations_for_login(db: AsyncSession, user_id: uuid.UUID) -> list[OrganizationSummary]:
    rows = await auth_service.list_user_organizations(db, user_id)
    return [
        OrganizationSummary(id=org.id, name=org.name, slug=org.slug, role=role.key)
        for org, _member, role in rows
    ]


@router.post("/register", status_code=status.HTTP_202_ACCEPTED, response_model=RegisterResponse)
async def register(payload: RegisterRequest, request: Request, db: AsyncSession = Depends(get_db)) -> RegisterResponse:
    settings = get_settings()
    await _rate_limit(request, "register", settings.rate_limit_register_per_minute)
    user, verification_token = await auth_service.register_user(
        db,
        email=str(payload.email),
        password=payload.password,
        full_name=payload.full_name,
        organization_name=payload.organization_name,
        request=request,
        settings=settings,
    )
    needs_verification = user.email_verified_at is None
    return RegisterResponse(
        user_id=user.id,
        verification_required=needs_verification,
        dev_verification_token=(verification_token if (needs_verification and settings.dev_return_tokens) else None),
    )


@router.post("/verify-email", response_model=VerifyEmailResponse)
async def verify_email(
    payload: VerifyEmailRequest, request: Request, response: Response, db: AsyncSession = Depends(get_db)
) -> VerifyEmailResponse:
    settings = get_settings()
    await _rate_limit(request, "verify_email", settings.rate_limit_verify_email_per_minute)
    user, org, membership, refresh_row, raw_refresh = await auth_service.verify_email(
        db, token=payload.token, request=request, settings=settings
    )
    role = await db.get(Role, membership.role_id)
    role_key = role.key if role is not None else "owner"
    access_token = create_access_token(
        user.id,
        user.email,
        amr=["pwd"],
        auth_time=refresh_row.auth_time,
        session_id=refresh_row.id,
        settings=settings,
    )
    _set_refresh_cookie(response, raw_refresh, settings)
    return VerifyEmailResponse(
        user=user_public(user),
        organization=org_summary(org, role_key),
        access_token=access_token,
        expires_in=settings.access_token_ttl_seconds,
        refresh_cookie_set=True,
    )


@router.post("/resend-verification", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(
    payload: ResendVerificationRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> dict:
    settings = get_settings()
    await _rate_limit(request, "resend_verification", settings.rate_limit_resend_verification_per_minute)
    await auth_service.resend_verification_email(
        db, email=str(payload.email), request=request, settings=settings
    )
    return {}


@router.post("/login", response_model=AuthResponse)
async def login(
    payload: LoginRequest, request: Request, response: Response, db: AsyncSession = Depends(get_db)
) -> AuthResponse:
    settings = get_settings()
    await _rate_limit(request, "login", settings.rate_limit_login_per_minute)
    user, amr, auth_time = await auth_service.authenticate_user(
        db,
        email=str(payload.email),
        password=payload.password,
        totp_code=payload.totp_code,
        request=request,
        settings=settings,
    )
    refresh_row, raw_refresh = await auth_service.create_refresh_session(
        db,
        user=user,
        auth_time=auth_time,
        amr=amr,
        user_agent=request.headers.get("user-agent"),
        ip_hash=None,
        settings=settings,
    )
    # Import locally to avoid a circular import at module load.
    from services.audit import request_ip_hash

    refresh_row.ip_hash = request_ip_hash(request)
    access_token = create_access_token(
        user.id,
        user.email,
        amr=amr,
        auth_time=auth_time,
        session_id=refresh_row.id,
        settings=settings,
    )
    _set_refresh_cookie(response, raw_refresh, settings)
    return AuthResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.access_token_ttl_seconds,
        user=user_public(user),
        organizations=await _organizations_for_login(db, user.id),
    )


def _check_refresh_request(request: Request, settings: Settings) -> None:
    """Refresh endpoint CSRF defences: custom header + allowed Origin."""
    if settings.is_local_or_test:
        return
    header = (request.headers.get("x-requested-with") or "").strip()
    if header.lower() != "xmlhttprequest":
        raise ProblemError(403, "csrf_check_failed", "Request rejected", "X-Requested-With header is required.")
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin and origin not in settings.cors_origins:
        raise ProblemError(403, "origin_not_allowed", "Request rejected", "The request origin is not allowed.")


@router.post("/refresh", response_model=RefreshResponse)
async def refresh(request: Request, response: Response, db: AsyncSession = Depends(get_db)) -> RefreshResponse:
    settings = get_settings()
    _check_refresh_request(request, settings)
    await _rate_limit(request, "refresh", settings.rate_limit_refresh_per_minute)
    raw_token = request.cookies.get(REFRESH_COOKIE_NAME)
    user, new_row, new_raw = await auth_service.rotate_refresh_token(
        db, raw_token=raw_token, request=request, settings=settings
    )
    access_token = create_access_token(
        user.id,
        user.email,
        amr=list(new_row.amr or ["pwd"]),
        auth_time=new_row.auth_time,
        session_id=new_row.id,
        settings=settings,
    )
    _set_refresh_cookie(response, new_raw, settings)
    return RefreshResponse(access_token=access_token, expires_in=settings.access_token_ttl_seconds)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    settings = get_settings()
    raw_token = request.cookies.get(REFRESH_COOKIE_NAME)
    if raw_token:
        await auth_service.revoke_refresh_by_token(db, raw_token)
    out = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_refresh_cookie(out, settings)
    return out


@router.post("/forgot-password", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(
    payload: ForgotPasswordRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> dict:
    settings = get_settings()
    await _rate_limit(request, "forgot_password", settings.rate_limit_password_reset_per_minute)
    await auth_service.forgot_password(db, email=str(payload.email), request=request, settings=settings)
    return {}


@router.post("/reset-password", status_code=status.HTTP_204_NO_CONTENT)
async def reset_password(
    payload: ResetPasswordRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    settings = get_settings()
    await _rate_limit(request, "reset_password", settings.rate_limit_password_reset_per_minute)
    await auth_service.reset_password(
        db, token=payload.token, new_password=payload.new_password, request=request, settings=settings
    )
    out = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_refresh_cookie(out, settings)
    return out


@router.post("/mfa/totp/enroll", response_model=MfaEnrollResponse)
async def mfa_enroll(
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> MfaEnrollResponse:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    url, codes = await auth_service.begin_mfa_enrollment(db, user, request=request)
    return MfaEnrollResponse(otp_auth_url=url, recovery_codes=codes)


@router.post("/mfa/totp/verify", status_code=status.HTTP_204_NO_CONTENT)
async def mfa_verify(
    payload: MfaVerifyRequest,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> Response:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    await auth_service.verify_mfa_code(db, user, payload.code, request=request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/step-up", response_model=StepUpResponse)
async def step_up_endpoint(
    payload: StepUpRequest,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> StepUpResponse:
    settings = get_settings()
    await _rate_limit(request, "step_up", settings.rate_limit_step_up_per_minute)
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    token, auth_time, _amr = await auth_service.step_up(
        db,
        user,
        password=payload.password,
        mfa_factor=payload.mfa_factor,
        code=payload.code,
        session_id=principal.session_id,
        request=request,
        settings=settings,
    )
    return StepUpResponse(
        access_token=token,
        expires_in=settings.access_token_ttl_seconds,
        auth_time=auth_time,
    )


@router.get("/sessions", response_model=SessionListResponse)
async def list_sessions(
    principal=Depends(require_user_principal), db: AsyncSession = Depends(get_db)
) -> SessionListResponse:
    now = datetime.now(UTC)
    rows = (
        await db.execute(
            select(RefreshToken)
            .where(RefreshToken.user_id == principal.user_id, RefreshToken.revoked_at.is_(None))
            .order_by(RefreshToken.created_at.desc())
        )
    ).scalars().all()
    items: list[SessionOut] = []
    for row in rows:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        if expires <= now:
            continue
        items.append(
            SessionOut(
                id=row.id,
                created_at=row.created_at,
                last_used_at=row.last_used_at,
                expires_at=row.expires_at,
                revoked_at=row.revoked_at,
                current=bool(principal.session_id and row.id == principal.session_id),
                user_agent=row.user_agent,
            )
        )
    return SessionListResponse(items=items)


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> Response:
    row = await db.get(RefreshToken, session_id)
    if row is None or row.user_id != principal.user_id:
        raise ProblemError(404, "session_not_found", "Session not found", "No such session for this account.")
    await auth_service.revoke_session_family(db, family_id=row.family_id, user_id=principal.user_id)
    record_audit(
        db,
        org_id=None,
        actor_type="user",
        actor_id=principal.user_id,
        action="auth.session_revoked",
        resource_type="refresh_session",
        resource_id=session_id,
        request_id=request_id_from(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
