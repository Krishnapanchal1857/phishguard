"""Investigation endpoints (docs/05 §4)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.errors import ProblemError
from api.pagination import decode_cursor, encode_cursor, normalize_limit
from database.models import (
    ApprovalRequest,
    DetectionFeedback,
    Evidence,
    Investigation,
    ResponseAction,
    RiskAssessment,
    User,
)
from database.models.enums import InvestigationStatus
from schemas.investigation import FeedbackCreateRequest, GenericInvestigationCreateRequest, RescanRequest
from services.audit import record_audit, request_id_from, request_ip_hash
from services.investigations import (
    build_email_artifact,
    build_file_artifact,
    build_message_artifact,
    build_qr_artifact,
    build_url_artifact,
    cancel_investigation,
    create_investigation,
    get_submission_metadata,
    investigation_status,
    iso,
    latest_assessment,
    serialize_investigation,
)
from services.object_storage import get_object_storage
from services.reports import build_report, export_report, generate_and_store_report
from workflows.dispatch import schedule_investigation

router = APIRouter(tags=["investigations"])


def _parse_uuid(value: str, *, code: str, title: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ProblemError(422, code, title, f"'{value}' is not a valid identifier.") from exc


def _can_read_all(ctx: OrgContext) -> bool:
    return "investigations.read_all" in ctx.permissions


def _visible_investigation_clause(ctx: OrgContext):
    if _can_read_all(ctx):
        return Investigation.org_id == ctx.org_id
    if ctx.user_id is None:
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "This identity cannot read investigations.")
    return and_(Investigation.org_id == ctx.org_id, Investigation.created_by == ctx.user_id)


async def _get_visible_investigation(db: AsyncSession, ctx: OrgContext, investigation_id: str) -> Investigation:
    inv_id = _parse_uuid(investigation_id, code="invalid_identifier", title="Invalid identifier")
    inv = await db.get(Investigation, inv_id)
    if inv is None or inv.org_id != ctx.org_id:
        raise ProblemError(404, "investigation_not_found", "Investigation not found", "No investigation with this identifier exists in the active organization.")
    if not _can_read_all(ctx):
        if ctx.user_id is None or inv.created_by != ctx.user_id:
            raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "You do not have access to this investigation.")
    return inv


def _normalize_dt(value: str | None, name: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProblemError(422, "validation_error", "Request validation failed", f"Invalid {name} datetime.") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _page(items: list[dict[str, Any]], *, limit: int, cursor: str | None) -> dict[str, Any]:
    # cursor is an opaque offset for simple stable listing in this implementation.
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


@router.post("/investigations", status_code=status.HTTP_202_ACCEPTED)
async def create_investigation_generic(
    body: GenericInvestigationCreateRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db: AsyncSession = Depends(get_db),
):
    artifact_type = body.artifact_type
    artifact = body.artifact
    if artifact_type == "url":
        artifact_obj = build_url_artifact(str(artifact.get("url") or ""), body.context)
    elif artifact_type == "message":
        artifact_obj = build_message_artifact(
            str(artifact.get("text") or ""),
            channel=str(artifact.get("channel") or "sms"),
            sender_hint=artifact.get("sender_hint"),
            context=body.context,
        )
    elif artifact_type == "email":
        raw = str(artifact.get("raw_email") or "")
        if not raw:
            raise ProblemError(422, "validation_error", "Request validation failed", "Email raw_email is required for JSON submission; use /scan/email for .eml upload.")
        artifact_obj = build_email_artifact(raw.encode("utf-8"), filename="pasted.eml", context=body.context)
    elif artifact_type == "qr":
        raise ProblemError(422, "validation_error", "Request validation failed", "QR scans require an image upload via /scan/qr.")
    elif artifact_type == "file":
        raise ProblemError(422, "validation_error", "Request validation failed", "File scans require a file upload via /scan/file.")
    else:
        raise ProblemError(422, "validation_error", "Request validation failed", "Unsupported artifact_type.")

    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact_obj,
        force=body.force,
        source="investigations.create",
        settings=getattr(request.app.state, "settings", None) or __import__("api.config", fromlist=["get_settings"]).get_settings(),
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": artifact_type, "reused": reused, "source": "investigations.create"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    status_code = status.HTTP_200_OK if reused else status.HTTP_202_ACCEPTED
    return JSONResponse(content=payload, status_code=status_code, headers={"Location": f"/api/v1/investigations/{investigation.id}", "Idempotent-Replayed": "true" if reused else "false"})


@router.get("/investigations")
async def list_investigations(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
    status_filter: str | None = Query(default=None, alias="status"),
    artifact_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    created_by: str | None = Query(default=None),
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    stmt = select(Investigation).where(_visible_investigation_clause(ctx))
    if status_filter:
        stmt = stmt.where(Investigation.status == status_filter)
    if artifact_type:
        stmt = stmt.where(Investigation.artifact_type == artifact_type)
    if created_by:
        stmt = stmt.where(Investigation.created_by == _parse_uuid(created_by, code="invalid_identifier", title="Invalid identifier"))
    start = _normalize_dt(from_, "from")
    end = _normalize_dt(to, "to")
    if start:
        stmt = stmt.where(Investigation.created_at >= start)
    if end:
        stmt = stmt.where(Investigation.created_at <= end)
    if q:
        like = f"%{q.strip().lower()[:200]}%"
        stmt = stmt.where(func.lower(Investigation.title).like(like))
    stmt = stmt.order_by(Investigation.created_at.desc(), Investigation.id.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items: list[dict[str, Any]] = []
    for row in rows:
        payload = await serialize_investigation(db, row)
        if risk_level and ((payload.get("risk") or {}).get("risk_level") != risk_level):
            continue
        # include evidence_count for list views
        evidence_count = int((await db.execute(select(func.count(Evidence.id)).where(Evidence.investigation_id == row.id))).scalar_one() or 0)
        payload["evidence_count"] = evidence_count
        payload["artifact"] = {"type": row.artifact_type, "sha256": row.artifact_sha256}
        items.append(payload)
    return _page(items, limit=limit, cursor=cursor)


@router.get("/investigations/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    payload = await serialize_investigation(db, inv)
    meta = await get_submission_metadata(db, inv)
    payload["artifact"] = {
        "type": inv.artifact_type,
        "sha256": inv.artifact_sha256,
        "object_key_present": bool(inv.artifact_object_key),
        "metadata": {k: v for k, v in meta.items() if k != "raw_email" and v is not None},
    }
    payload["decision"] = inv.decision_json
    payload["evidence_count"] = int((await db.execute(select(func.count(Evidence.id)).where(Evidence.investigation_id == inv.id))).scalar_one() or 0)
    return payload


@router.get("/investigations/{investigation_id}/status")
async def get_investigation_status(
    investigation_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    return await investigation_status(db, inv)


@router.get("/investigations/{investigation_id}/evidence")
async def list_investigation_evidence(
    investigation_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
    evidence_type: str | None = Query(default=None),
    category: str | None = Query(default=None),
    limit: int = Query(default=50),
    cursor: str | None = Query(default=None),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    limit = normalize_limit(limit, default=50, maximum=200)
    stmt = select(Evidence).where(Evidence.investigation_id == inv.id).order_by(Evidence.created_at.asc(), Evidence.id.asc())
    if evidence_type:
        stmt = stmt.where(Evidence.evidence_type == evidence_type)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        payload = row.payload or {}
        row_category = payload.get("category") or row.evidence_type
        if category and row_category != category:
            continue
        items.append(
            {
                "id": str(row.id),
                "investigation_id": str(row.investigation_id),
                "evidence_type": row.evidence_type,
                "category": row_category,
                "title": row.title,
                "summary": row.summary,
                "payload": payload,
                "reliability": float(row.reliability) if row.reliability is not None else None,
                "source_name": row.source_name,
                "source_url": row.source_url,
                "observed_at": iso(row.observed_at),
                "collected_at": iso(row.collected_at),
                "agent_run_id": str(row.agent_run_id) if row.agent_run_id else None,
                "tool_execution_id": str(row.tool_execution_id) if row.tool_execution_id else None,
                "indicator_id": str(row.indicator_id) if row.indicator_id else None,
                "raw_available": bool(row.raw_object_key),
            }
        )
    return _page(items, limit=limit, cursor=cursor)


@router.get("/evidence/{evidence_id}")
async def get_evidence(
    evidence_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    ev_id = _parse_uuid(evidence_id, code="invalid_identifier", title="Invalid identifier")
    row = await db.get(Evidence, ev_id)
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Evidence not found", "No evidence record with this identifier exists in the active organization.")
    # visibility follows investigation
    inv = await db.get(Investigation, row.investigation_id)
    if inv is None:
        raise ProblemError(404, "not_found", "Evidence not found", "The linked investigation was not found.")
    if not _can_read_all(ctx) and (ctx.user_id is None or inv.created_by != ctx.user_id):
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "You do not have access to this evidence.")
    return {
        "id": str(row.id),
        "organization_id": str(row.org_id),
        "investigation_id": str(row.investigation_id),
        "evidence_type": row.evidence_type,
        "category": (row.payload or {}).get("category") or row.evidence_type,
        "title": row.title,
        "summary": row.summary,
        "payload": row.payload or {},
        "reliability": float(row.reliability) if row.reliability is not None else None,
        "source_name": row.source_name,
        "source_url": row.source_url,
        "observed_at": iso(row.observed_at),
        "collected_at": iso(row.collected_at),
        "agent_run_id": str(row.agent_run_id) if row.agent_run_id else None,
        "tool_execution_id": str(row.tool_execution_id) if row.tool_execution_id else None,
        "indicator_id": str(row.indicator_id) if row.indicator_id else None,
        "raw_available": bool(row.raw_object_key),
    }


@router.get("/evidence/{evidence_id}/download")
async def download_evidence(
    evidence_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    ev_id = _parse_uuid(evidence_id, code="invalid_identifier", title="Invalid identifier")
    row = await db.get(Evidence, ev_id)
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Evidence not found", "No evidence record with this identifier exists.")
    inv = await db.get(Investigation, row.investigation_id)
    if inv is None or (not _can_read_all(ctx) and (ctx.user_id is None or inv.created_by != ctx.user_id)):
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "You do not have access to this evidence.")
    if not row.raw_object_key:
        raise ProblemError(404, "raw_unavailable", "Raw evidence unavailable", "Raw evidence for this record is not retained.")
    storage = get_object_storage()
    url = await storage.presigned_get_url(row.raw_object_key)
    if url:
        return Response(status_code=302, headers={"Location": url})
    # Local fallback: stream bytes through API.
    try:
        data = await storage.get_bytes(row.raw_object_key)
    except Exception as exc:
        raise ProblemError(404, "raw_unavailable", "Raw evidence unavailable", "The stored raw evidence object could not be read.") from exc
    return Response(content=data, media_type="application/octet-stream")


@router.get("/investigations/{investigation_id}/report")
async def get_investigation_report(
    investigation_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    if inv.status not in {InvestigationStatus.COMPLETED.value, InvestigationStatus.FAILED.value, InvestigationStatus.CANCELLED.value} and not inv.report_object_key:
        # allow report if it exists, otherwise not ready
        assessment = await latest_assessment(db, inv.id)
        if assessment is None or not assessment.is_final:
            raise ProblemError(409, "report_not_ready", "Report not ready", "The investigation does not have a final report yet.")
    return await build_report(db, inv)


@router.get("/investigations/{investigation_id}/report/export")
async def export_investigation_report(
    investigation_id: str,
    format: str = Query(default="json", pattern="^(json|pdf)$"),
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    key, data, media_type, filename = await export_report(db, inv, format)
    return Response(content=data, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.post("/investigations/{investigation_id}/cancel")
async def cancel_investigation_endpoint(
    investigation_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    if not _can_read_all(ctx) and (ctx.user_id is None or inv.created_by != ctx.user_id):
        # creator or read_all role may cancel
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "Only the creator or a user with read-all access can cancel this investigation.")
    inv = await cancel_investigation(db, inv, actor_user_id=ctx.user_id)
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.cancelled",
        resource_type="investigation",
        resource_id=inv.id,
        metadata={"status": inv.status},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return JSONResponse(content=await serialize_investigation(db, inv), status_code=status.HTTP_202_ACCEPTED)


@router.post("/investigations/{investigation_id}/feedback", status_code=status.HTTP_201_CREATED)
async def create_feedback(
    investigation_id: str,
    body: FeedbackCreateRequest,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("feedback.submit")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    if ctx.user_id is None:
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "Feedback requires a user identity.")
    row = DetectionFeedback(
        org_id=ctx.org_id,
        investigation_id=inv.id,
        user_id=ctx.user_id,
        label=body.label,
        notes=body.notes,
    )
    db.add(row)
    await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.feedback_submitted",
        resource_type="investigation",
        resource_id=inv.id,
        metadata={"label": body.label},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return {
        "id": str(row.id),
        "investigation_id": str(inv.id),
        "label": row.label,
        "notes": row.notes,
        "created_at": iso(row.created_at),
        "message": "Feedback recorded. It will be used for labelled analytics and does not change the deterministic risk score.",
    }


@router.post("/investigations/{investigation_id}/rescan", status_code=status.HTTP_202_ACCEPTED)
async def rescan_investigation(
    investigation_id: str,
    body: RescanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db: AsyncSession = Depends(get_db),
):
    inv = await _get_visible_investigation(db, ctx, investigation_id)
    # Rebuild artifact from stored metadata when possible; force a fresh investigation.
    meta = await get_submission_metadata(db, inv)
    artifact_type = inv.artifact_type
    if artifact_type == "url":
        # We don't store raw URL in metadata beyond redacted form; use title fallback.
        # Prefer stored object bytes? for URL the raw bytes are the URL.
        raw = await get_object_storage().get_bytes(inv.artifact_object_key) if inv.artifact_object_key else b""
        url = raw.decode("utf-8", errors="replace").strip() or meta.get("url") or inv.title.replace("URL investigation · ", "")
        artifact = build_url_artifact(url, meta.get("context") or body.context)
    elif artifact_type == "message":
        raw = await get_object_storage().get_bytes(inv.artifact_object_key) if inv.artifact_object_key else b""
        artifact = build_message_artifact(raw.decode("utf-8", errors="replace"), channel=str(meta.get("channel") or "sms"), sender_hint=meta.get("sender_hint"), context=body.context or meta.get("context"))
    elif artifact_type == "email":
        raw = await get_object_storage().get_bytes(inv.artifact_object_key) if inv.artifact_object_key else b""
        artifact = build_email_artifact(raw, filename=meta.get("filename"), context=body.context or meta.get("context"))
    elif artifact_type == "qr":
        raw = await get_object_storage().get_bytes(inv.artifact_object_key) if inv.artifact_object_key else b""
        artifact = build_qr_artifact(raw, filename=meta.get("filename"), context=body.context or meta.get("context"))
    elif artifact_type == "file":
        raw = await get_object_storage().get_bytes(inv.artifact_object_key) if inv.artifact_object_key else b""
        artifact = build_file_artifact(raw, filename=meta.get("filename"), context=body.context or meta.get("context"))
    else:
        raise ProblemError(422, "validation_error", "Request validation failed", "Unsupported artifact type for rescan.")

    new_inv, _reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=True,
        source="investigations.rescan",
        settings=__import__("api.config", fromlist=["get_settings"]).get_settings(),
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.rescan_requested",
        resource_type="investigation",
        resource_id=new_inv.id,
        metadata={"source_investigation_id": str(inv.id), "artifact_type": artifact_type},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    payload = await serialize_investigation(db, new_inv, reused=False)
    await db.commit()
    await schedule_investigation(background_tasks, new_inv.id, new_inv.org_id)
    await db.refresh(new_inv)
    payload = await serialize_investigation(db, new_inv, reused=False)
    return JSONResponse(content=payload, status_code=status.HTTP_202_ACCEPTED, headers={"Location": f"/api/v1/investigations/{new_inv.id}"})
