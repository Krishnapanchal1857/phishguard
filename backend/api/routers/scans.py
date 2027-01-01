"""Scan submission endpoints (docs/05 §5)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status

from api.config import get_settings
from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.errors import ProblemError
from database.models.enums import InvestigationStatus
from schemas.investigation import EmailJsonScanRequest, MessageScanRequest, UrlScanRequest
from services.audit import record_audit, request_id_from, request_ip_hash
from services.investigations import (
    build_email_artifact,
    build_file_artifact,
    build_message_artifact,
    build_qr_artifact,
    build_url_artifact,
    create_investigation,
    serialize_investigation,
)
from workflows.dispatch import schedule_investigation

router = APIRouter(tags=["scans"])

MAX_EMAIL_BYTES = 10 * 1024 * 1024
MAX_QR_BYTES = 5 * 1024 * 1024
MAX_FILE_BYTES = 25 * 1024 * 1024


async def _read_upload(upload: UploadFile, *, max_bytes: int, code: str, label: str) -> bytes:
    data = await upload.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ProblemError(
            413,
            code,
            "Upload too large",
            f"{label} exceeds the maximum allowed size of {max_bytes} bytes.",
        )
    return data


def _scan_response(investigation: dict, *, reused: bool) -> tuple[dict, int, dict[str, str]]:
    status_code = status.HTTP_200_OK if reused else status.HTTP_202_ACCEPTED
    headers = {
        "Location": f"/api/v1/investigations/{investigation['id']}",
        "Idempotent-Replayed": "true" if reused else "false",
    }
    return investigation, status_code, headers


@router.post("/scan/url", status_code=status.HTTP_202_ACCEPTED)
async def scan_url(
    body: UrlScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db=Depends(get_db),
):
    settings = get_settings()
    artifact = build_url_artifact(body.url, body.context)
    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=body.force,
        source="scan.url",
        settings=settings,
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": "url", "reused": reused, "source": "scan.url"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request, settings),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    body_out, code, headers = _scan_response(payload, reused=reused)
    return _json(body_out, status_code=code, headers=headers)


from fastapi.responses import JSONResponse


def _json(payload: dict, *, status_code: int, headers: dict[str, str]) -> JSONResponse:
    return JSONResponse(content=payload, status_code=status_code, headers=headers)


@router.post("/scan/message", status_code=status.HTTP_202_ACCEPTED)
async def scan_message(
    body: MessageScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db=Depends(get_db),
):
    settings = get_settings()
    artifact = build_message_artifact(body.text, channel=body.channel, sender_hint=body.sender_hint, context=body.context)
    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=body.force,
        source="scan.message",
        settings=settings,
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": "message", "channel": body.channel, "reused": reused, "source": "scan.message"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request, settings),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    body_out, code, headers = _scan_response(payload, reused=reused)
    return _json(body_out, status_code=code, headers=headers)


@router.post("/scan/email", status_code=status.HTTP_202_ACCEPTED)
async def scan_email(
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db=Depends(get_db),
    file: UploadFile | None = File(default=None),
    context: str | None = Form(default=None),
    force: bool = Form(default=False),
):
    settings = get_settings()
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        body = EmailJsonScanRequest.model_validate(await request.json())
        raw = body.raw_email.encode("utf-8")
        filename = "pasted.eml"
        artifact = build_email_artifact(raw, filename=filename, context=body.context)
        force_flag = body.force
        source = "scan.email.json"
    else:
        if file is None:
            raise ProblemError(422, "validation_error", "Request validation failed", "Provide an .eml file upload or a JSON raw_email payload.")
        raw = await _read_upload(file, max_bytes=MAX_EMAIL_BYTES, code="upload_too_large", label="Email")
        if not raw:
            raise ProblemError(422, "validation_error", "Request validation failed", "Uploaded email file is empty.")
        artifact = build_email_artifact(raw, filename=file.filename, context=context)
        force_flag = bool(force)
        source = "scan.email.multipart"
    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=force_flag,
        source=source,
        settings=settings,
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": "email", "reused": reused, "source": source},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request, settings),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    body_out, code, headers = _scan_response(payload, reused=reused)
    return _json(body_out, status_code=code, headers=headers)


@router.post("/scan/qr", status_code=status.HTTP_202_ACCEPTED)
async def scan_qr(
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db=Depends(get_db),
    image: UploadFile = File(...),
    context: str | None = Form(default=None),
    force: bool = Form(default=False),
):
    settings = get_settings()
    raw = await _read_upload(image, max_bytes=MAX_QR_BYTES, code="upload_too_large", label="QR image")
    if not raw:
        raise ProblemError(422, "validation_error", "Request validation failed", "Uploaded QR image is empty.")
    artifact = build_qr_artifact(raw, filename=image.filename, context=context)
    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=bool(force),
        source="scan.qr",
        settings=settings,
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": "qr", "reused": reused, "source": "scan.qr"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request, settings),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    body_out, code, headers = _scan_response(payload, reused=reused)
    return _json(body_out, status_code=code, headers=headers)


@router.post("/scan/file", status_code=status.HTTP_202_ACCEPTED)
async def scan_file(
    request: Request,
    background_tasks: BackgroundTasks,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.create")),
    db=Depends(get_db),
    file: UploadFile = File(...),
    context: str | None = Form(default=None),
    force: bool = Form(default=False),
):
    settings = get_settings()
    max_bytes = int(settings.upload_max_file_mb) * 1024 * 1024
    raw = await _read_upload(file, max_bytes=max_bytes, code="upload_too_large", label="File")
    if not raw:
        raise ProblemError(422, "validation_error", "Request validation failed", "Uploaded file is empty.")
    artifact = build_file_artifact(raw, filename=file.filename, context=context)
    investigation, reused = await create_investigation(
        db,
        org_id=ctx.org_id,
        user_id=ctx.user_id,
        artifact=artifact,
        force=bool(force),
        source="scan.file",
        settings=settings,
    )
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        metadata={"artifact_type": "file", "reused": reused, "source": "scan.file"},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request, settings),
    )
    payload = await serialize_investigation(db, investigation, reused=reused)
    if not reused and investigation.status == InvestigationStatus.QUEUED.value:
        await db.commit()
        await schedule_investigation(background_tasks, investigation.id, investigation.org_id)
        await db.refresh(investigation)
        payload = await serialize_investigation(db, investigation, reused=reused)
    body_out, code, headers = _scan_response(payload, reused=reused)
    return _json(body_out, status_code=code, headers=headers)
