"""Current-user profile and notification preference endpoints (docs/05 §3, §9)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db, require_user_principal
from api.errors import ProblemError
from database.models import User
from schemas.auth import (
    NotificationPreferences,
    OrganizationSummary,
    UserMe,
    UserUpdateRequest,
)
from services import auth as auth_service
from services import notifications as notification_service

router = APIRouter(prefix="/users", tags=["users"])


async def load_user_me(db: AsyncSession, user: User) -> UserMe:
    rows = await auth_service.list_user_organizations(db, user.id)
    orgs = [
        OrganizationSummary(id=org.id, name=org.name, slug=org.slug, role=role.key)
        for org, _member, role in rows
    ]
    return UserMe(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        status=user.status,
        email_verified=user.email_verified_at is not None,
        email_verified_at=user.email_verified_at,
        mfa_enabled=user.mfa_enabled_at is not None,
        organizations=orgs,
        preferences=NotificationPreferences(**notification_service.notification_preferences(user)),
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


@router.get("/me", response_model=UserMe)
async def get_me(
    principal=Depends(require_user_principal), db: AsyncSession = Depends(get_db)
) -> UserMe:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    return await load_user_me(db, user)


@router.patch("/me", response_model=UserMe)
async def update_me(
    payload: UserUpdateRequest,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> UserMe:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    prefs = dict(user.preferences or {})
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.preferences is not None:
        prefs["notifications"] = notification_service.notification_preferences(user) | {
            k: v for k, v in payload.preferences.model_dump().items()
        }
        prefs["notifications"]["security_alerts"] = True
        prefs["notifications"]["approval_updates"] = True
    user.preferences = prefs
    await db.flush()
    return await load_user_me(db, user)


@router.get("/me/notification-preferences", response_model=NotificationPreferences)
async def get_notification_preferences(
    principal=Depends(require_user_principal), db: AsyncSession = Depends(get_db)
) -> NotificationPreferences:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    return NotificationPreferences(**notification_service.notification_preferences(user))


@router.put("/me/notification-preferences", response_model=NotificationPreferences)
async def put_notification_preferences(
    payload: NotificationPreferences,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> NotificationPreferences:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    values = payload.model_dump()
    # Security-critical notifications cannot be disabled.
    values["security_alerts"] = True
    values["approval_updates"] = True
    prefs = dict(user.preferences or {})
    prefs["notifications"] = values
    user.preferences = prefs
    await db.flush()
    return NotificationPreferences(**values)
