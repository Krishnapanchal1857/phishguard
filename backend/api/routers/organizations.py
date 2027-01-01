"""Organizations, memberships, invitations and deletion lifecycle (docs/05 §10)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import get_settings
from api.deps import (
    OrgContext,
    enforce_step_up,
    get_current_principal,
    get_db,
    get_org_context,
    require_permission,
    require_user_principal,
)
from api.errors import ProblemError
from api.pagination import clamp_limit, decode_cursor, page_payload
from database.models import Organization, User
from schemas.auth import OrganizationSummary
from schemas.common import StrictModel
from schemas.organization import (
    InvitationAcceptRequest,
    InvitationAcceptResponse,
    InvitationCreateRequest,
    InvitationOut,
    MemberRoleUpdateRequest,
    OrganizationCreateRequest,
    OrganizationDeletionResponse,
    OrganizationMemberOut,
    OrganizationUpdateRequest,
    UserOrganizationOut,
)
from services import auth as auth_service
from services import organizations as org_service
from services.audit import request_id_from

router = APIRouter(tags=["organizations"])

# Leave room for the `/api/v1` prefix.
API_PREFIX = "/api/v1"


class OrganizationDeletionBody(StrictModel):
    """Accept both `confirm` (spec) and `confirmation` (older UI payload)."""

    confirm: str | None = Field(default=None, min_length=1, max_length=200)
    confirmation: str | None = Field(default=None, min_length=1, max_length=200)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def org_payload(org: Organization) -> dict[str, Any]:
    settings = org.settings if isinstance(org.settings, dict) else {}
    deletion = settings.get("deletion") if isinstance(settings.get("deletion"), dict) else None
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan": org.plan,
        "status": org.status,
        "settings": settings,
        "timezone": settings.get("timezone"),
        "retention": settings.get("retention"),
        "notification_defaults": settings.get("notification_defaults"),
        "llm_content_policy": settings.get("llm_content_policy"),
        "deletion_scheduled_at": deletion.get("scheduled_for") if deletion else None,
        "deletion_requested_at": deletion.get("requested_at") if deletion else None,
        "deleted_at": org.deleted_at,
        "created_at": org.created_at,
        "updated_at": org.updated_at,
    }


def _user_org_out(org: Organization, role_key: str, joined_at: datetime | None) -> UserOrganizationOut:
    return UserOrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        role=role_key,
        plan=org.plan,
        status=org.status,
        joined_at=joined_at,
    )


@router.get("/organizations")
async def list_my_organizations(
    principal=Depends(require_user_principal), db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    rows = await auth_service.list_user_organizations(db, principal.user_id)
    items = [_user_org_out(org, role.key, membership.joined_at) for org, membership, role in rows]
    return {"items": [item.model_dump(mode="json") for item in items]}


@router.post("/organizations", status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreateRequest,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    org, _membership, _role = await org_service.create_organization(
        db, user=user, name=payload.name, request=request
    )
    return org_payload(org)


@router.get("/organizations/{org_id}")
async def get_organization(ctx: OrgContext = Depends(get_org_context)) -> dict[str, Any]:
    return org_payload(ctx.organization)


@router.patch("/organizations/{org_id}")
async def patch_organization(
    payload: OrganizationUpdateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("org.manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org = await org_service.update_organization(
        db, org=ctx.organization, ctx=ctx, payload=payload, request=request
    )
    return org_payload(org)


@router.delete("/organizations/{org_id}")
async def delete_organization(
    payload: OrganizationDeletionBody,
    request: Request,
    ctx: OrgContext = Depends(require_permission("org.manage")),
    db: AsyncSession = Depends(get_db),
) -> OrganizationDeletionResponse:
    enforce_step_up(ctx, destructive=True)
    confirm = payload.confirm or payload.confirmation or ""
    scheduled_for = await org_service.schedule_deletion(
        db, org=ctx.organization, ctx=ctx, confirm=confirm, request=request
    )
    return OrganizationDeletionResponse(
        organization_id=ctx.org_id,
        status="pending_deletion",
        deletion_scheduled_for=scheduled_for,
        grace_days=max(1, int(get_settings().deletion_grace_days)),
    )


@router.post("/organizations/{org_id}/deletion/cancel")
async def cancel_organization_deletion(
    request: Request,
    ctx: OrgContext = Depends(require_permission("org.manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    org = await org_service.cancel_deletion(db, org=ctx.organization, ctx=ctx, request=request)
    return org_payload(org)


@router.get("/organizations/{org_id}/members")
async def list_members(
    cursor: str | None = Query(None),
    limit: int | None = Query(None),
    q: str | None = Query(None),
    role: str | None = Query(None),
    ctx: OrgContext = Depends(get_org_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    include_email = "members.manage" in ctx.permissions
    items: list[OrganizationMemberOut] = await org_service.list_members(
        db, org_id=ctx.org_id, include_email=include_email
    )
    if role:
        items = [item for item in items if item.role == role]
    if q:
        needle = q.strip().lower()
        items = [
            item
            for item in items
            if needle in item.full_name.lower()
            or (item.email and needle in item.email.lower())
            or needle in item.role.lower()
        ]
    lim = clamp_limit(limit)
    offset = int(decode_cursor(cursor).get("o", 0))
    page = items[offset : offset + lim]
    payload = page_payload(page, offset=offset, limit=lim, total=len(items))
    return {**payload, "items": [item.model_dump(mode="json") for item in page]}


@router.patch("/organizations/{org_id}/members/{user_id}")
async def patch_member_role(
    user_id: uuid.UUID,
    payload: MemberRoleUpdateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("members.manage")),
    db: AsyncSession = Depends(get_db),
) -> OrganizationMemberOut:
    return await org_service.update_member_role(
        db,
        org_id=ctx.org_id,
        actor_ctx=ctx,
        target_user_id=user_id,
        new_role_key=payload.role,
        request=request,
    )


@router.delete("/organizations/{org_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_member(
    user_id: uuid.UUID,
    request: Request,
    ctx: OrgContext = Depends(require_permission("members.manage")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    await org_service.remove_member(
        db, org_id=ctx.org_id, actor_ctx=ctx, target_user_id=user_id, request=request
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/organizations/{org_id}/invitations")
async def list_invitations(
    ctx: OrgContext = Depends(require_permission("members.manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = await org_service.list_pending_invitations(db, org_id=ctx.org_id)
    items = [
        InvitationOut(
            id=invitation.id,
            email=invitation.email,
            role=role.key,
            status="pending",
            expires_at=invitation.expires_at,
            created_at=invitation.created_at,
            invited_by_user_id=invitation.invited_by_user_id,
        )
        for invitation, role in rows
    ]
    return {"items": [i.model_dump(mode="json") for i in items], "next_cursor": None, "has_more": False}


@router.post("/organizations/{org_id}/invitations", status_code=status.HTTP_201_CREATED)
async def create_invitation(
    payload: InvitationCreateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("members.manage")),
    db: AsyncSession = Depends(get_db),
) -> InvitationOut:
    invitation, role = await org_service.create_invitation(
        db,
        org=ctx.organization,
        actor_ctx=ctx,
        email=str(payload.email),
        role_key=payload.role,
        request=request,
    )
    return InvitationOut(
        id=invitation.id,
        email=invitation.email,
        role=role.key,
        status="pending",
        expires_at=invitation.expires_at,
        created_at=invitation.created_at,
        invited_by_user_id=invitation.invited_by_user_id,
    )


@router.delete("/organizations/{org_id}/invitations/{invitation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_invitation(
    invitation_id: uuid.UUID,
    request: Request,
    ctx: OrgContext = Depends(require_permission("members.manage")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    await org_service.revoke_invitation(
        db, org_id=ctx.org_id, invitation_id=invitation_id, actor_ctx=ctx, request=request
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/invitations/accept", response_model=InvitationAcceptResponse)
async def accept_invitation(
    payload: InvitationAcceptRequest,
    request: Request,
    principal=Depends(require_user_principal),
    db: AsyncSession = Depends(get_db),
) -> InvitationAcceptResponse:
    user = await db.get(User, principal.user_id)
    if user is None:
        raise ProblemError(401, "not_authenticated", "Authentication required")
    org, membership, role = await org_service.accept_invitation(
        db, user=user, token=payload.token, request=request
    )
    return InvitationAcceptResponse(
        organization=OrganizationSummary(id=org.id, name=org.name, slug=org.slug, role=role.key),
        role=role.key,
        membership_id=membership.id,
    )
