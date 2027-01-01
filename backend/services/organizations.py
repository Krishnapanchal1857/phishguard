"""Organization lifecycle, memberships and invitations."""

from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import get_settings
from api.errors import ProblemError
from database.base import utcnow
from database.models import Organization, OrganizationMember, OrgInvitation, Role, User
from database.session import set_tenant_context
from schemas.auth import DEFAULT_NOTIFICATION_PREFERENCES
from schemas.organization import (
    OrganizationMemberOut,
    OrganizationUpdateRequest,
)
from security.redaction import redact_email
from security.tokens import generate_opaque_token, hash_opaque_token
from services.audit import record_audit, request_id_from, request_ip_hash
from services.auth import (
    _unique_org_slug,
    default_org_settings,
    find_user_by_email,
    get_role,
    normalize_email,
    revoke_all_user_sessions,
)
from services.notifications import send_invitation_email

ROLE_OWNER = "owner"
RETENTION_KEYS = (
    "raw_artifact_days",
    "evidence_days",
    "agent_execution_days",
    "scan_history_days",
    "approval_action_days",
    "audit_log_days",
    "notification_days",
    "campaign_days",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_owner(ctx: Any) -> None:
    if getattr(ctx, "role", None) != ROLE_OWNER:
        raise ProblemError(
            403,
            "owner_role_required",
            "Owner role required",
            "Only an organization owner can perform this action.",
        )


async def create_organization(
    db: AsyncSession, *, user: User, name: str, request: Request | None = None
) -> tuple[Organization, OrganizationMember, Role]:
    cleaned = " ".join((name or "").split())
    if len(cleaned) < 2:
        raise ProblemError(
            422,
            "validation_error",
            "Request validation failed",
            "One or more request fields are invalid.",
            errors=[{"field": "name", "code": "string_too_short", "message": "Organization name must be at least 2 characters."}],
        )
    settings = get_settings()
    org_id = uuid.uuid4()
    org = Organization(
        id=org_id,
        name=cleaned[:120],
        slug=await _unique_org_slug(db, cleaned),
        plan="free",
        status="active",
        settings=default_org_settings(settings),
    )
    # Switch tenant context to the new organization before inserting tenant-scoped rows.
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
        metadata={"name": org.name, "slug": org.slug, "via": "create_endpoint"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return org, membership, owner


def _merge_notification_defaults(current: dict[str, Any], updates: dict[str, Any]) -> dict[str, Any]:
    merged = dict(DEFAULT_NOTIFICATION_PREFERENCES)
    if isinstance(current, dict):
        for key in merged:
            if key in current:
                merged[key] = bool(current[key])
    for key, value in updates.items():
        if value is not None and key in merged:
            merged[key] = bool(value)
    # Security-critical categories cannot be disabled.
    merged["security_alerts"] = True
    merged["approval_updates"] = True
    return merged


async def update_organization(
    db: AsyncSession,
    *,
    org: Organization,
    ctx: Any,
    payload: OrganizationUpdateRequest,
    request: Request | None = None,
) -> Organization:
    org_settings = copy.deepcopy(org.settings or {})
    if not isinstance(org_settings, dict):
        org_settings = default_org_settings()
    org_settings.setdefault("timezone", get_settings().default_timezone or "UTC")
    org_settings.setdefault("retention", default_org_settings()["retention"])
    org_settings.setdefault("notification_defaults", dict(DEFAULT_NOTIFICATION_PREFERENCES))
    changed: list[str] = []

    if payload.name is not None and payload.name != org.name:
        org.name = payload.name
        changed.append("name")
    if payload.timezone is not None and payload.timezone != org_settings.get("timezone"):
        org_settings["timezone"] = payload.timezone
        changed.append("timezone")
    if payload.retention is not None:
        updates = payload.retention.model_dump(exclude_none=True)
        retention = dict(org_settings.get("retention") or {})
        for key, value in updates.items():
            if key in RETENTION_KEYS and value is not None:
                if not (1 <= int(value) <= 3650):
                    raise ProblemError(
                        422,
                        "validation_error",
                        "Request validation failed",
                        "One or more request fields are invalid.",
                        errors=[{"field": f"retention.{key}", "code": "retention_out_of_bounds", "message": "Retention days must be between 1 and 3650."}],
                    )
                retention[key] = int(value)
        org_settings["retention"] = retention
        changed.append("retention")
    if payload.notification_defaults is not None:
        org_settings["notification_defaults"] = _merge_notification_defaults(
            org_settings.get("notification_defaults") or {}, payload.notification_defaults.model_dump(exclude_none=True)
        )
        changed.append("notification_defaults")
    if payload.llm_content_policy is not None:
        org_settings["llm_content_policy"] = payload.llm_content_policy
        changed.append("llm_content_policy")

    # Reassign so SQLAlchemy detects the JSON change.
    org.settings = org_settings
    if changed:
        record_audit(
            db,
            org_id=org.id,
            actor_type="user" if ctx.principal.auth_method == "user" else "api_key",
            actor_id=ctx.principal.user_id or ctx.principal.api_key_id,
            action="organization.updated",
            resource_type="organization",
            resource_id=org.id,
            metadata={"fields": changed},
            request_id=request_id_from(request),
            ip_hash=request_ip_hash(request),
        )
    await db.flush()
    return org


async def schedule_deletion(
    db: AsyncSession, *, org: Organization, ctx: Any, confirm: str, request: Request | None = None
) -> datetime:
    _require_owner(ctx)
    if org.status == "pending_deletion":
        raise ProblemError(
            409,
            "deletion_already_pending",
            "Deletion already scheduled",
            "This organization is already pending deletion.",
        )
    if (confirm or "").strip() != org.name:
        raise ProblemError(
            400,
            "confirmation_mismatch",
            "Confirmation does not match",
            "Type the exact organization name to confirm deletion.",
        )
    settings = get_settings()
    now = utcnow()
    grace_days = max(1, int(settings.deletion_grace_days))
    scheduled_for = now + timedelta(days=grace_days)
    org_settings = copy.deepcopy(org.settings or {})
    org_settings["deletion"] = {
        "scheduled_for": scheduled_for.isoformat(),
        "requested_at": now.isoformat(),
        "requested_by": str(ctx.user_id),
        "grace_days": grace_days,
    }
    org.settings = org_settings
    org.status = "pending_deletion"
    record_audit(
        db,
        org_id=org.id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="organization.deletion_scheduled",
        resource_type="organization",
        resource_id=org.id,
        metadata={"grace_days": grace_days, "scheduled_for": scheduled_for.isoformat()},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return scheduled_for


async def cancel_deletion(
    db: AsyncSession, *, org: Organization, ctx: Any, request: Request | None = None
) -> Organization:
    _require_owner(ctx)
    if org.status != "pending_deletion":
        raise ProblemError(
            409,
            "deletion_not_pending",
            "Deletion not pending",
            "This organization does not have a pending deletion to cancel.",
        )
    org_settings = copy.deepcopy(org.settings or {})
    org_settings.pop("deletion", None)
    org.settings = org_settings
    org.status = "active"
    record_audit(
        db,
        org_id=org.id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="organization.deletion_cancelled",
        resource_type="organization",
        resource_id=org.id,
        metadata={"status": "active"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return org


# ---------------------------------------------------------------------------
# Members
# ---------------------------------------------------------------------------


async def list_members(
    db: AsyncSession, *, org_id: uuid.UUID, include_email: bool
) -> list[OrganizationMemberOut]:
    rows = (
        await db.execute(
            select(OrganizationMember, User, Role)
            .join(User, User.id == OrganizationMember.user_id)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(OrganizationMember.org_id == org_id)
            .order_by(OrganizationMember.joined_at.asc(), OrganizationMember.id.asc())
        )
    ).all()
    items: list[OrganizationMemberOut] = []
    for membership, user, role in rows:
        items.append(
            OrganizationMemberOut(
                id=membership.id,
                user_id=membership.user_id,
                full_name=user.full_name,
                email=user.email if include_email else None,
                role=role.key,
                role_name=role.name,
                status=membership.status,
                joined_at=membership.joined_at,
            )
        )
    return items


async def _count_active_owners(db: AsyncSession, org_id: uuid.UUID) -> int:
    count = (
        await db.execute(
            select(func.count(OrganizationMember.id))
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(
                OrganizationMember.org_id == org_id,
                OrganizationMember.status == "active",
                Role.key == ROLE_OWNER,
            )
        )
    ).scalar_one()
    return int(count or 0)


async def update_member_role(
    db: AsyncSession,
    *,
    org_id: uuid.UUID,
    actor_ctx: Any,
    target_user_id: uuid.UUID,
    new_role_key: str,
    request: Request | None = None,
) -> OrganizationMemberOut:
    if actor_ctx.role != ROLE_OWNER and actor_ctx.user_id != target_user_id:
        pass  # owner checks below are based on target role
    if actor_ctx.user_id is not None and actor_ctx.user_id == target_user_id:
        raise ProblemError(
            403,
            "self_role_change_forbidden",
            "Self role change forbidden",
            "You cannot change your own role. Ask another owner or administrator.",
        )
    membership = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == org_id,
                OrganizationMember.user_id == target_user_id,
                OrganizationMember.status == "active",
            )
        )
    ).scalars().first()
    if membership is None:
        raise ProblemError(404, "member_not_found", "Member not found", "No active member with this user id exists in the organization.")
    current_role = await db.get(Role, membership.role_id)
    current_key = current_role.key if current_role else ""
    new_role = await get_role(db, new_role_key)
    if new_role.key == ROLE_OWNER and actor_ctx.role != ROLE_OWNER:
        raise ProblemError(
            403, "owner_role_required", "Owner role required", "Only an owner may grant the owner role."
        )
    if current_key == ROLE_OWNER:
        if actor_ctx.role != ROLE_OWNER:
            raise ProblemError(
                403, "owner_role_required", "Owner role required", "Only an owner may change another owner's role."
            )
        if new_role.key != ROLE_OWNER and await _count_active_owners(db, org_id) <= 1:
            raise ProblemError(
                409,
                "last_owner_protected",
                "Last owner protected",
                "The last active owner of an organization cannot be demoted.",
            )
    if current_key == new_role.key:
        return OrganizationMemberOut(
            id=membership.id,
            user_id=membership.user_id,
            full_name="",
            email=None,
            role=new_role.key,
            role_name=new_role.name,
            status=membership.status,
            joined_at=membership.joined_at,
        )
    membership.role_id = new_role.id
    record_audit(
        db,
        org_id=org_id,
        actor_type="user",
        actor_id=actor_ctx.user_id,
        action="member.role_updated",
        resource_type="organization_member",
        resource_id=membership.id,
        metadata={"target_user_id": str(target_user_id), "from_role": current_key, "to_role": new_role.key},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    user = await db.get(User, target_user_id)
    return OrganizationMemberOut(
        id=membership.id,
        user_id=membership.user_id,
        full_name=user.full_name if user else "",
        email=user.email if user else None,
        role=new_role.key,
        role_name=new_role.name,
        status=membership.status,
        joined_at=membership.joined_at,
    )


async def remove_member(
    db: AsyncSession,
    *,
    org_id: uuid.UUID,
    actor_ctx: Any,
    target_user_id: uuid.UUID,
    request: Request | None = None,
) -> None:
    membership = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == org_id,
                OrganizationMember.user_id == target_user_id,
                OrganizationMember.status == "active",
            )
        )
    ).scalars().first()
    if membership is None:
        raise ProblemError(404, "member_not_found", "Member not found", "No active member with this user id exists in the organization.")
    target_role = await db.get(Role, membership.role_id)
    if target_role is not None and target_role.key == ROLE_OWNER:
        if actor_ctx.role != ROLE_OWNER:
            raise ProblemError(
                403, "owner_role_required", "Owner role required", "Only an owner may remove another owner."
            )
        if await _count_active_owners(db, org_id) <= 1:
            raise ProblemError(
                409,
                "last_owner_protected",
                "Last owner protected",
                "The last active owner of an organization cannot be removed.",
            )
    await db.delete(membership)
    # Sessions are not org-scoped in this build, so removing a member revokes all their sessions.
    await revoke_all_user_sessions(db, target_user_id)
    record_audit(
        db,
        org_id=org_id,
        actor_type="user",
        actor_id=actor_ctx.user_id,
        action="member.removed",
        resource_type="organization_member",
        resource_id=membership.id,
        metadata={"target_user_id": str(target_user_id), "role": target_role.key if target_role else None},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()


# ---------------------------------------------------------------------------
# Invitations
# ---------------------------------------------------------------------------


async def create_invitation(
    db: AsyncSession,
    *,
    org: Organization,
    actor_ctx: Any,
    email: str,
    role_key: str,
    request: Request | None = None,
) -> tuple[OrgInvitation, Role]:
    settings = get_settings()
    normalized = normalize_email(email)
    if role_key == ROLE_OWNER and actor_ctx.role != ROLE_OWNER:
        raise ProblemError(
            403, "owner_role_required", "Owner role required", "Only an owner may grant the owner role."
        )
    role = await get_role(db, role_key)
    existing_user = await find_user_by_email(db, normalized)
    if existing_user is not None:
        existing_member = (
            await db.execute(
                select(OrganizationMember.id).where(
                    OrganizationMember.org_id == org.id,
                    OrganizationMember.user_id == existing_user.id,
                    OrganizationMember.status == "active",
                )
            )
        ).scalar_one_or_none()
        if existing_member is not None:
            raise ProblemError(
                409, "already_member", "Already a member", "This user is already an active member of the organization."
            )

    now = utcnow()
    pending = (
        await db.execute(
            select(OrgInvitation).where(
                OrgInvitation.org_id == org.id,
                func.lower(OrgInvitation.email) == normalized,
                OrgInvitation.accepted_at.is_(None),
                OrgInvitation.revoked_at.is_(None),
            )
        )
    ).scalars().first()
    if pending is not None:
        if _as_utc(pending.expires_at) > now:
            raise ProblemError(
                409,
                "invitation_exists",
                "Invitation already pending",
                "A pending invitation for this email already exists in the organization.",
            )
        pending.revoked_at = now
        await db.flush()

    token = generate_opaque_token()
    invitation = OrgInvitation(
        org_id=org.id,
        email=normalized,
        role_id=role.id,
        token_hash=hash_opaque_token(token),
        expires_at=now + timedelta(hours=max(1, settings.invitation_ttl_hours)),
        invited_by_user_id=actor_ctx.user_id,
    )
    db.add(invitation)
    await db.flush()
    actor_user = await db.get(User, actor_ctx.user_id) if actor_ctx.user_id else None
    record_audit(
        db,
        org_id=org.id,
        actor_type="user" if actor_ctx.user_id else "system",
        actor_id=actor_ctx.user_id,
        action="invitation.created",
        resource_type="org_invitation",
        resource_id=invitation.id,
        metadata={"email": redact_email(normalized), "role": role.key},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await send_invitation_email(
        to=normalized,
        token=token,
        organization_name=org.name,
        role_name=role.name,
        inviter_name=(actor_user.full_name if actor_user else "") or "An administrator",
        expires_hours=settings.invitation_ttl_hours,
        settings=settings,
    )
    return invitation, role


async def list_pending_invitations(
    db: AsyncSession, *, org_id: uuid.UUID, now: datetime | None = None
) -> list[tuple[OrgInvitation, Role]]:
    now = now or utcnow()
    rows = (
        await db.execute(
            select(OrgInvitation, Role)
            .join(Role, Role.id == OrgInvitation.role_id)
            .where(
                OrgInvitation.org_id == org_id,
                OrgInvitation.accepted_at.is_(None),
                OrgInvitation.revoked_at.is_(None),
                OrgInvitation.expires_at > now,
            )
            .order_by(OrgInvitation.created_at.desc())
        )
    ).all()
    return [(row[0], row[1]) for row in rows]


async def revoke_invitation(
    db: AsyncSession,
    *,
    org_id: uuid.UUID,
    invitation_id: uuid.UUID,
    actor_ctx: Any,
    request: Request | None = None,
) -> None:
    invitation = (
        await db.execute(
            select(OrgInvitation).where(OrgInvitation.id == invitation_id, OrgInvitation.org_id == org_id)
        )
    ).scalars().first()
    if invitation is None:
        raise ProblemError(404, "invitation_not_found", "Invitation not found", "No invitation with this identifier exists in the organization.")
    if invitation.accepted_at is not None:
        raise ProblemError(
            409, "invitation_already_accepted", "Invitation already accepted", "Accepted invitations cannot be revoked."
        )
    if invitation.revoked_at is not None:
        raise ProblemError(409, "invitation_not_pending", "Invitation not pending", "The invitation is no longer pending.")
    invitation.revoked_at = utcnow()
    record_audit(
        db,
        org_id=org_id,
        actor_type="user" if actor_ctx.user_id else "system",
        actor_id=actor_ctx.user_id,
        action="invitation.revoked",
        resource_type="org_invitation",
        resource_id=invitation.id,
        metadata={"email": redact_email(invitation.email)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()


async def accept_invitation(
    db: AsyncSession, *, user: User, token: str, request: Request | None = None
) -> tuple[Organization, OrganizationMember, Role]:
    now = utcnow()
    invitation = (
        await db.execute(select(OrgInvitation).where(OrgInvitation.token_hash == hash_opaque_token(token)))
    ).scalars().first()
    if (
        invitation is None
        or invitation.accepted_at is not None
        or invitation.revoked_at is not None
        or _as_utc(invitation.expires_at) <= now
    ):
        raise ProblemError(
            400,
            "invalid_or_expired_invitation",
            "Invalid or expired invitation",
            "The invitation is invalid, already used, revoked, or has expired.",
        )
    if normalize_email(user.email) != normalize_email(invitation.email):
        raise ProblemError(
            403,
            "invitation_email_mismatch",
            "Invitation email mismatch",
            "This invitation was issued to a different email address.",
        )
    org = await db.get(Organization, invitation.org_id)
    if org is None or org.deleted_at is not None or org.status == "suspended":
        raise ProblemError(
            409, "organization_unavailable", "Organization unavailable", "The inviting organization is not available."
        )
    if org.status == "pending_deletion":
        raise ProblemError(
            409, "organization_pending_deletion", "Organization pending deletion", "The inviting organization is pending deletion."
        )
    role = await db.get(Role, invitation.role_id)
    if role is None:
        raise ProblemError(409, "organization_unavailable", "Organization unavailable", "The invitation role no longer exists.")

    # Set tenant context to the inviting org before writing the membership row (PostgreSQL RLS).
    await set_tenant_context(db, org.id, user.id, request_id_from(request))
    membership = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == org.id, OrganizationMember.user_id == user.id
            )
        )
    ).scalars().first()
    if membership is not None and membership.status == "active":
        raise ProblemError(
            409, "already_member", "Already a member", "You are already an active member of this organization."
        )
    if membership is not None:
        membership.role_id = role.id
        membership.status = "active"
        membership.joined_at = now
    else:
        membership = OrganizationMember(
            org_id=org.id, user_id=user.id, role_id=role.id, status="active", joined_at=now
        )
        db.add(membership)
    invitation.accepted_at = now
    await db.flush()
    record_audit(
        db,
        org_id=org.id,
        actor_type="user",
        actor_id=user.id,
        action="invitation.accepted",
        resource_type="org_invitation",
        resource_id=invitation.id,
        metadata={"role": role.key, "membership_id": str(membership.id)},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    await db.flush()
    return org, membership, role
