"""Response action and incident endpoints (docs/05 §8)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.errors import ProblemError
from api.pagination import decode_cursor, encode_cursor, normalize_limit
from database.models import ApprovalRequest, Incident, Investigation, ResponseAction, User
from schemas.response import ApprovalDecisionBody, IncidentCreateRequest, IncidentPatchRequest, ResponseActionRequest
from services.actions import (
    ACTION_CATALOGUE,
    PUBLIC_CATALOGUE,
    approve_action,
    cancel_action,
    execute_action,
    expire_due_approvals,
    reject_action,
    request_action,
    serialize_action,
)
from services.audit import record_audit, request_id_from, request_ip_hash
from services.investigations import iso
from workflows.dispatch import schedule_resume

router = APIRouter(tags=["response"])


def _parse_uuid(value: str, *, name: str = "identifier") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ProblemError(422, "invalid_identifier", "Invalid identifier", f"'{value}' is not a valid {name}.") from exc


def _page(items: list[dict], *, limit: int, cursor: str | None) -> dict:
    offset = 0
    if cursor:
        raw = decode_cursor(cursor)
        try:
            offset = max(0, int(raw.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
    slice_items = items[offset : offset + limit]
    next_offset = offset + limit
    next_cursor = encode_cursor({"offset": next_offset}) if next_offset < len(items) else None
    return {"items": slice_items, "next_cursor": next_cursor, "has_more": next_cursor is not None}


def _ensure_user(ctx: OrgContext) -> None:
    if not ctx.principal.is_user or ctx.user_id is None:
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "This operation requires an interactive user session.")


@router.get("/response/action-catalogue")
async def get_action_catalogue(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
):
    return {"items": list(PUBLIC_CATALOGUE)}


@router.get("/response/actions")
async def list_response_actions(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
    db: AsyncSession = Depends(get_db),
    status_filter: str | None = Query(default=None, alias="status"),
    action_type: str | None = Query(default=None),
    investigation_id: str | None = Query(default=None),
    incident_id: str | None = Query(default=None),
    approval_status: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    await expire_due_approvals(db, org_id=ctx.org_id)
    limit = normalize_limit(limit)
    stmt = select(ResponseAction).where(ResponseAction.org_id == ctx.org_id)
    if status_filter:
        stmt = stmt.where(ResponseAction.status == status_filter)
    if action_type:
        stmt = stmt.where(ResponseAction.action_type == action_type)
    if investigation_id:
        stmt = stmt.where(ResponseAction.investigation_id == _parse_uuid(investigation_id, name="investigation_id"))
    if incident_id:
        stmt = stmt.where(ResponseAction.incident_id == _parse_uuid(incident_id, name="incident_id"))
    stmt = stmt.order_by(ResponseAction.created_at.desc(), ResponseAction.id.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        payload = await serialize_action(db, row)
        if approval_status:
            current = ((payload.get("approval") or {}).get("status"))
            if current != approval_status:
                continue
        items.append(payload)
    return _page(items, limit=limit, cursor=cursor)


@router.get("/response/actions/{action_id}")
async def get_response_action(
    action_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
    db: AsyncSession = Depends(get_db),
):
    await expire_due_approvals(db, org_id=ctx.org_id)
    row = await db.get(ResponseAction, _parse_uuid(action_id, name="action_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "action_not_found", "Response action not found", "No response action with this identifier exists in the active organization.")
    return await serialize_action(db, row)


@router.post("/response/actions", status_code=status.HTTP_201_CREATED)
async def create_response_action(
    body: ResponseActionRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.request")),
    db: AsyncSession = Depends(get_db),
):
    _ensure_user(ctx)
    investigation_id = _parse_uuid(body.investigation_id, name="investigation_id") if body.investigation_id else None
    if investigation_id is not None:
        inv = await db.get(Investigation, investigation_id)
        if inv is None or inv.org_id != ctx.org_id:
            raise ProblemError(404, "investigation_not_found", "Investigation not found", "The referenced investigation was not found in this organization.")
    action, created = await request_action(
        db,
        org_id=ctx.org_id,
        investigation_id=investigation_id,
        action_type=body.action_type,
        requested_by_user_id=ctx.user_id,
        target_ref=body.target_ref,
        reason=body.reason,
        parameters=body.parameters,
        ttl_hours=body.ttl_hours,
        actor_user_id=ctx.user_id,
    )
    # AUTO actions proposed by a user can execute immediately (idempotent executor).
    if created and action.policy_mode == "auto" and action.status == "proposed":
        await execute_action(db, action, actor_user_id=ctx.user_id)
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="response_action.created",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type, "created": created, "status": action.status},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    payload = await serialize_action(db, action, message="Action recorded." if not created else None)
    return JSONResponse(content=payload, status_code=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


@router.post("/response/actions/{action_id}/approve")
async def approve_response_action(
    action_id: str,
    body: ApprovalDecisionBody,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.approve")),
    db: AsyncSession = Depends(get_db),
):
    _ensure_user(ctx)
    await expire_due_approvals(db, org_id=ctx.org_id)
    action, message = await approve_action(
        db,
        action_id=_parse_uuid(action_id, name="action_id"),
        actor=ctx,
        expected_version=body.expected_version,
        reason=body.reason,
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    # If fully approved (not waiting for second approver), execute.
    resume_inv = None
    if action.status == "approved":
        await execute_action(db, action, actor_user_id=ctx.user_id)
        if action.investigation_id is not None:
            inv = await db.get(Investigation, action.investigation_id)
            if inv is not None and inv.status == "awaiting_approval":
                resume_inv = (inv.id, inv.org_id)
    payload = await serialize_action(db, action, message=message)
    if resume_inv is not None:
        await db.commit()
        await schedule_resume(background_tasks, resume_inv[0], resume_inv[1])
    return payload


@router.post("/response/actions/{action_id}/reject")
async def reject_response_action(
    action_id: str,
    body: ApprovalDecisionBody,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.approve")),
    db: AsyncSession = Depends(get_db),
):
    _ensure_user(ctx)
    reason = (body.reason or "").strip()
    if not reason:
        raise ProblemError(422, "validation_error", "Request validation failed", "A rejection reason is required.")
    await expire_due_approvals(db, org_id=ctx.org_id)
    action, message = await reject_action(
        db,
        action_id=_parse_uuid(action_id, name="action_id"),
        actor=ctx,
        expected_version=body.expected_version,
        reason=reason,
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    # Rejected action may unblock the investigation (it will finalize with rejection recorded).
    resume_inv = None
    if action.investigation_id is not None:
        inv = await db.get(Investigation, action.investigation_id)
        if inv is not None and inv.status == "awaiting_approval":
            from services.investigations import pending_approval_count

            pending = await pending_approval_count(db, inv.id)
            if pending == 0:
                resume_inv = (inv.id, inv.org_id)
    payload = await serialize_action(db, action, message=message)
    if resume_inv is not None:
        await db.commit()
        await schedule_resume(background_tasks, resume_inv[0], resume_inv[1])
    return payload


@router.post("/response/actions/{action_id}/cancel")
async def cancel_response_action(
    action_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.request")),
    db: AsyncSession = Depends(get_db),
    body: dict | None = None,
):
    _ensure_user(ctx)
    expected_version = None
    if isinstance(body, dict) and body.get("expected_version") is not None:
        try:
            expected_version = int(body["expected_version"])
        except (TypeError, ValueError):
            expected_version = None
    action = await cancel_action(
        db,
        action_id=_parse_uuid(action_id, name="action_id"),
        actor=ctx,
        expected_version=expected_version,
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return await serialize_action(db, action, message="Action cancelled.")


# ------------------------------------------------------------------ Incidents

def _serialize_incident(row: Incident, *, investigation_title: str | None = None) -> dict:
    return {
        "id": str(row.id),
        "organization_id": str(row.org_id),
        "investigation_id": str(row.investigation_id) if row.investigation_id else None,
        "campaign_id": str(row.campaign_id) if row.campaign_id else None,
        "title": row.title,
        "severity": row.severity,
        "status": row.status,
        "assignee_id": str(row.assignee_id) if row.assignee_id else None,
        "investigation_title": investigation_title,
        "opened_at": iso(row.opened_at),
        "resolved_at": iso(row.resolved_at),
        "created_at": iso(row.created_at),
        "updated_at": iso(row.updated_at or row.created_at),
    }


@router.get("/incidents")
async def list_incidents(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
    db: AsyncSession = Depends(get_db),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    assignee_id: str | None = Query(default=None),
    investigation_id: str | None = Query(default=None),
    campaign_id: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    stmt = select(Incident).where(Incident.org_id == ctx.org_id)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if assignee_id:
        stmt = stmt.where(Incident.assignee_id == _parse_uuid(assignee_id, name="assignee_id"))
    if investigation_id:
        stmt = stmt.where(Incident.investigation_id == _parse_uuid(investigation_id, name="investigation_id"))
    if campaign_id:
        stmt = stmt.where(Incident.campaign_id == _parse_uuid(campaign_id, name="campaign_id"))
    stmt = stmt.order_by(Incident.opened_at.desc(), Incident.id.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        title = None
        if row.investigation_id:
            inv = await db.get(Investigation, row.investigation_id)
            title = inv.title if inv else None
        items.append(_serialize_incident(row, investigation_title=title))
    return _page(items, limit=limit, cursor=cursor)


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: IncidentCreateRequest,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.request")),
    db: AsyncSession = Depends(get_db),
):
    _ensure_user(ctx)
    inv_id = _parse_uuid(body.investigation_id, name="investigation_id") if body.investigation_id else None
    if inv_id is not None:
        inv = await db.get(Investigation, inv_id)
        if inv is None or inv.org_id != ctx.org_id:
            raise ProblemError(404, "investigation_not_found", "Investigation not found", "The referenced investigation was not found.")
    campaign_id = _parse_uuid(body.campaign_id, name="campaign_id") if body.campaign_id else None
    assignee = _parse_uuid(body.assignee_id, name="assignee_id") if body.assignee_id else None
    row = Incident(
        org_id=ctx.org_id,
        investigation_id=inv_id,
        campaign_id=campaign_id,
        title=body.title.strip(),
        severity=body.severity,
        status="open",
        assignee_id=assignee,
        opened_at=datetime.now(UTC),
    )
    db.add(row)
    await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="incident.created",
        resource_type="incident",
        resource_id=row.id,
        metadata={"severity": row.severity, "investigation_id": str(inv_id) if inv_id else None},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return _serialize_incident(row)


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(Incident, _parse_uuid(incident_id, name="incident_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Incident not found", "No incident with this identifier exists in the active organization.")
    title = None
    if row.investigation_id:
        inv = await db.get(Investigation, row.investigation_id)
        title = inv.title if inv else None
    payload = _serialize_incident(row, investigation_title=title)
    actions = (
        await db.execute(
            select(ResponseAction).where(ResponseAction.incident_id == row.id).order_by(ResponseAction.created_at.desc())
        )
    ).scalars().all()
    payload["response_actions"] = [await serialize_action(db, a) for a in actions]
    return payload


@router.patch("/incidents/{incident_id}")
async def patch_incident(
    incident_id: str,
    body: IncidentPatchRequest,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.request")),
    db: AsyncSession = Depends(get_db),
):
    _ensure_user(ctx)
    row = await db.get(Incident, _parse_uuid(incident_id, name="incident_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Incident not found", "No incident with this identifier exists in the active organization.")
    # No version column on Incident; ignore expected_version except presence is tolerated.
    if body.title is not None:
        row.title = body.title.strip()
    if body.severity is not None:
        row.severity = body.severity
    if body.status is not None:
        allowed = {
            "open": {"investigating", "contained", "resolved", "closed"},
            "investigating": {"contained", "resolved", "closed", "open"},
            "contained": {"resolved", "investigating", "closed"},
            "resolved": {"closed", "investigating"},
            "closed": {"open"},
        }
        if body.status != row.status and body.status not in allowed.get(row.status, set()):
            raise ProblemError(409, "invalid_state_transition", "Invalid state transition", f"Incident cannot move from '{row.status}' to '{body.status}'.")
        row.status = body.status
        if body.status in {"resolved", "closed"} and row.resolved_at is None:
            row.resolved_at = datetime.now(UTC)
        if body.status in {"open", "investigating", "contained"}:
            row.resolved_at = None
    if body.assignee_id is not None:
        row.assignee_id = _parse_uuid(body.assignee_id, name="assignee_id") if body.assignee_id else None
    await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="incident.updated",
        resource_type="incident",
        resource_id=row.id,
        metadata={"status": row.status, "severity": row.severity},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return _serialize_incident(row)


@router.get("/incidents/{incident_id}/timeline")
async def get_incident_timeline(
    incident_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.read")),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(Incident, _parse_uuid(incident_id, name="incident_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Incident not found", "No incident with this identifier exists in the active organization.")
    actions = (
        await db.execute(select(ResponseAction).where(ResponseAction.incident_id == row.id).order_by(ResponseAction.created_at.asc()))
    ).scalars().all()
    events = [
        {
            "id": f"incident:{row.id}:opened",
            "type": "incident.opened",
            "title": "Incident opened",
            "summary": row.title,
            "created_at": iso(row.opened_at),
        }
    ]
    for action in actions:
        events.append(
            {
                "id": f"action:{action.id}",
                "type": "response_action",
                "title": f"Action: {action.action_type}",
                "summary": f"Status {action.status}" + (f" ({action.failure_code})" if action.failure_code else ""),
                "created_at": iso(action.created_at),
            }
        )
    if row.resolved_at:
        events.append({"id": f"incident:{row.id}:resolved", "type": "incident.resolved", "title": "Incident resolved", "summary": row.status, "created_at": iso(row.resolved_at)})
    events.sort(key=lambda e: e.get("created_at") or "")
    return {"items": events}
