"""Organization admin endpoints: detection rules, integrations, audit, API keys, health."""

from __future__ import annotations

import csv
import io
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import get_settings
from api.deps import (
    OrgContext,
    enforce_step_up,
    get_db,
    get_org_context,
    require_any_permission,
    require_permission,
)
from api.errors import ProblemError
from api.pagination import clamp_limit, decode_cursor, page_payload
from database.models import (
    ApiKey,
    AuditLog,
    DetectionRule,
    OrganizationIntegration,
)
from database.models.enums import IntegrationStatus
from schemas.admin import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyOut,
    AuditLogOut,
    ComponentHealth,
    DetectionRuleCreateRequest,
    DetectionRuleOut,
    DetectionRuleTestRequest,
    DetectionRuleTestResponse,
    DetectionRuleUpdateRequest,
    IntegrationOut,
    IntegrationTestResult,
    IntegrationUpdateRequest,
    ProviderHealth,
    RuleMatchOut,
    SystemHealthResponse,
)
from security.api_keys import generate_api_key
from security.crypto import decrypt_value, encrypt_value
from security.rbac import API_KEY_ALLOWED_SCOPES, ROLE_KEYS
from services.audit import record_audit, request_id_from, request_ip_hash
from services.rules import test_rule, validate_definition

router = APIRouter(tags=["admin"])

_SECRET_PURPOSE = "org_integration_secrets"
_ACCOUNT_ALIASES = ("password", "Password", "pass", "current_password")


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------


def _rule_out(rule: DetectionRule) -> DetectionRuleOut:
    return DetectionRuleOut(
        id=rule.id,
        org_id=rule.org_id,
        rule_key=rule.rule_key,
        rule_type=rule.rule_type,
        artifact_type=rule.artifact_type,
        language=rule.language,
        definition=rule.definition or {},
        severity=float(rule.severity),
        enabled=rule.enabled,
        version=rule.version,
        is_system=rule.org_id is None,
        created_by_user_id=rule.created_by_user_id,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
    )


@router.get("/organizations/{org_id}/detection-rules")
async def list_detection_rules(
    artifact_type: str | None = Query(None),
    rule_type: str | None = Query(None),
    enabled: bool | None = Query(None),
    ctx: OrgContext = Depends(require_any_permission("rules.manage", "analytics.read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(DetectionRule).where(
        (DetectionRule.org_id.is_(None)) | (DetectionRule.org_id == ctx.org_id)
    )
    if artifact_type:
        stmt = stmt.where(DetectionRule.artifact_type == artifact_type)
    if rule_type:
        stmt = stmt.where(DetectionRule.rule_type == rule_type)
    if enabled is not None:
        stmt = stmt.where(DetectionRule.enabled == enabled)
    rows = (
        await db.execute(stmt.order_by(DetectionRule.rule_key.asc(), DetectionRule.version.desc()))
    ).scalars().all()
    # Only the newest version of each (org, rule_key) is listed.
    seen: set[tuple[str, str | None]] = set()
    items: list[dict[str, Any]] = []
    for row in rows:
        key = (row.rule_key, str(row.org_id) if row.org_id else None)
        if key in seen:
            continue
        seen.add(key)
        items.append(_rule_out(row).model_dump(mode="json"))
    return {"items": items}


@router.post(
    "/organizations/{org_id}/detection-rules",
    status_code=status.HTTP_201_CREATED,
    response_model=DetectionRuleOut,
)
async def create_detection_rule(
    payload: DetectionRuleCreateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("rules.manage")),
    db: AsyncSession = Depends(get_db),
) -> DetectionRuleOut:
    validate_definition(payload.rule_type, payload.definition)
    latest = (
        await db.execute(
            select(func.max(DetectionRule.version)).where(
                DetectionRule.org_id == ctx.org_id, DetectionRule.rule_key == payload.rule_key
            )
        )
    ).scalar_one_or_none()
    if latest is not None and payload.enabled:
        # Replace the active version of this org rule key.
        active = (
            await db.execute(
                select(DetectionRule).where(
                    DetectionRule.org_id == ctx.org_id,
                    DetectionRule.rule_key == payload.rule_key,
                    DetectionRule.enabled.is_(True),
                )
            )
        ).scalars().all()
        for row in active:
            row.enabled = False
    rule = DetectionRule(
        org_id=ctx.org_id,
        rule_key=payload.rule_key,
        rule_type=payload.rule_type,
        artifact_type=payload.artifact_type,
        language=payload.language,
        definition=payload.definition,
        severity=payload.severity,
        enabled=payload.enabled,
        version=int(latest or 0) + 1,
        created_by_user_id=ctx.user_id,
    )
    db.add(rule)
    await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user" if ctx.user_id else "api_key",
        actor_id=ctx.user_id or ctx.principal.api_key_id,
        action="detection_rule.created",
        resource_type="detection_rule",
        resource_id=rule.id,
        metadata={"rule_key": rule.rule_key, "rule_type": rule.rule_type, "version": rule.version},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return _rule_out(rule)


@router.patch("/organizations/{org_id}/detection-rules/{rule_id}", response_model=DetectionRuleOut)
async def patch_detection_rule(
    rule_id: uuid.UUID,
    payload: DetectionRuleUpdateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("rules.manage")),
    db: AsyncSession = Depends(get_db),
) -> DetectionRuleOut:
    rule = await db.get(DetectionRule, rule_id)
    if rule is None or (rule.org_id is not None and rule.org_id != ctx.org_id):
        raise ProblemError(404, "rule_not_found", "Rule not found", "No detection rule with this identifier exists.")
    if rule.org_id is None:
        raise ProblemError(
            403,
            "system_rule_immutable",
            "System rule is immutable",
            "System rules cannot be edited or disabled; create an organization rule instead.",
        )
    semantic_change = any(
        value is not None for value in (payload.definition, payload.severity, payload.language)
    )
    if semantic_change:
        new_definition = payload.definition if payload.definition is not None else (rule.definition or {})
        validate_definition(rule.rule_type, new_definition)
        new_language = payload.language or rule.language
        new_severity = float(payload.severity) if payload.severity is not None else float(rule.severity)
        new_enabled = True if payload.enabled is None else bool(payload.enabled)
        # Retire the current version, then create the next immutable version.
        rule.enabled = False
        latest = (
            await db.execute(
                select(func.max(DetectionRule.version)).where(
                    DetectionRule.org_id == ctx.org_id, DetectionRule.rule_key == rule.rule_key
                )
            )
        ).scalar_one_or_none()
        new_rule = DetectionRule(
            org_id=ctx.org_id,
            rule_key=rule.rule_key,
            rule_type=rule.rule_type,
            artifact_type=rule.artifact_type,
            language=new_language,
            definition=new_definition,
            severity=new_severity,
            enabled=new_enabled,
            version=int(latest or rule.version) + 1,
            created_by_user_id=ctx.user_id,
        )
        db.add(new_rule)
        await db.flush()
        target = new_rule
    else:
        target = rule
        if payload.enabled is not None:
            if payload.enabled and not target.enabled:
                # Disable any other active version of the same key first.
                siblings = (
                    await db.execute(
                        select(DetectionRule).where(
                            DetectionRule.org_id == ctx.org_id,
                            DetectionRule.rule_key == target.rule_key,
                            DetectionRule.enabled.is_(True),
                            DetectionRule.id != target.id,
                        )
                    )
                ).scalars().all()
                for sibling in siblings:
                    sibling.enabled = False
            target.enabled = bool(payload.enabled)
        await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user" if ctx.user_id else "api_key",
        actor_id=ctx.user_id or ctx.principal.api_key_id,
        action="detection_rule.updated",
        resource_type="detection_rule",
        resource_id=target.id,
        metadata={"rule_key": target.rule_key, "version": target.version, "enabled": target.enabled},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return _rule_out(target)


@router.delete("/organizations/{org_id}/detection-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_detection_rule(
    rule_id: uuid.UUID,
    request: Request,
    ctx: OrgContext = Depends(require_permission("rules.manage")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    rule = await db.get(DetectionRule, rule_id)
    if rule is None or (rule.org_id is not None and rule.org_id != ctx.org_id):
        raise ProblemError(404, "rule_not_found", "Rule not found", "No detection rule with this identifier exists.")
    if rule.org_id is None:
        raise ProblemError(403, "system_rule_immutable", "System rule is immutable", "System rules cannot be disabled.")
    rule.enabled = False
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user" if ctx.user_id else "api_key",
        actor_id=ctx.user_id or ctx.principal.api_key_id,
        action="detection_rule.disabled",
        resource_type="detection_rule",
        resource_id=rule.id,
        metadata={"rule_key": rule.rule_key, "version": rule.version},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/organizations/{org_id}/detection-rules/test", response_model=DetectionRuleTestResponse)
async def test_detection_rule(
    payload: DetectionRuleTestRequest,
    ctx: OrgContext = Depends(require_permission("rules.manage")),
) -> DetectionRuleTestResponse:
    result = test_rule(payload.rule_type, payload.definition, payload.sample_text)
    return DetectionRuleTestResponse(
        rule_type=payload.rule_type,
        artifact_type=payload.artifact_type,
        matched=result.matched,
        match_count=result.match_count,
        matches=[RuleMatchOut(**m.as_dict()) for m in result.matches],
        score=result.score,
        duration_ms=result.duration_ms,
        truncated=result.truncated,
    )


# ---------------------------------------------------------------------------
# Integrations
# ---------------------------------------------------------------------------

_PROVIDER_META: dict[str, dict[str, Any]] = {
    "virustotal": {"required_fields": ["VIRUSTOTAL_API_KEY"], "category": "threat_intelligence"},
    "urlhaus": {"required_fields": ["URLHAUS_AUTH_KEY"], "category": "threat_intelligence"},
    "phishtank": {"required_fields": ["PHISHTANK_APP_KEY"], "category": "threat_intelligence"},
    "google_web_risk": {
        "required_fields": ["GOOGLE_WEB_RISK_API_KEY"],
        "category": "threat_intelligence",
        "config_fields": ["project_id"],
    },
    "abuseipdb": {"required_fields": ["ABUSEIPDB_API_KEY"], "category": "threat_intelligence"},
    "openphish": {"required_fields": ["OPENPHISH_API_KEY"], "category": "threat_intelligence"},
    "rdap": {"required_fields": [], "category": "threat_intelligence"},
    "dns": {"required_fields": [], "category": "network_data", "config_fields": ["resolver_url"]},
}


def _platform_provider_statuses() -> list[dict[str, Any]]:
    try:
        from intelligence.registry import get_registry

        return get_registry().list_providers()
    except Exception:  # pragma: no cover - intelligence package optional at import
        return []


def _decrypt_secret_names(row: OrganizationIntegration | None) -> list[str]:
    if row is None or not row.secret_ref:
        return []
    try:
        blob = decrypt_value(row.secret_ref, purpose=_SECRET_PURPOSE)
        data = json.loads(blob)
        if isinstance(data, dict):
            return sorted(str(k) for k, v in data.items() if v)
    except Exception:
        return []
    return []


def _integration_out(platform: dict[str, Any], row: OrganizationIntegration | None) -> IntegrationOut:
    key = str(platform.get("key"))
    meta = _PROVIDER_META.get(key, {"required_fields": []})
    required = list(meta.get("required_fields") or [])
    secret_names = _decrypt_secret_names(row)
    config = dict(row.config or {}) if row is not None else {}
    configured_fields = sorted(set(secret_names) | set(config.keys()))
    missing = [field for field in required if field not in secret_names]
    if row is None:
        platform_status = str(platform.get("status") or "not_configured")
        status_value = platform_status if platform_status in {"configured", "disabled", "not_configured", "error"} else "not_configured"
        config_out: dict[str, Any] = {}
        last_test = None
    else:
        if row.status == IntegrationStatus.DISABLED.value:
            status_value = "disabled"
        elif row.status == IntegrationStatus.ERROR.value:
            status_value = "error"
        elif missing:
            status_value = "not_configured"
        else:
            status_value = "configured"
        config_out = config
        last_test = IntegrationTestResult(**row.last_test_result) if isinstance(row.last_test_result, dict) else None
    return IntegrationOut(
        provider_key=key,
        display_name=str(platform.get("display_name") or key),
        category=str(meta.get("category") or "threat_intelligence"),
        provider_version=platform.get("provider_version"),
        status=status_value,  # type: ignore[arg-type]
        platform_status=str(platform.get("status")) if platform.get("status") else None,
        org_status=status_value,
        requires_credentials=bool(platform.get("requires_credentials", bool(required))),
        required_fields=required,
        configured_fields=configured_fields,
        missing_fields=missing or list(platform.get("missing_credentials") or []),
        config=config_out,
        enabled=bool(platform.get("enabled", False)),
        last_tested_at=row.last_tested_at if row is not None else None,
        last_test=last_test,
        notes=str(platform.get("notes") or ""),
    )


async def _get_integration_row(
    db: AsyncSession, org_id: uuid.UUID, provider_key: str
) -> OrganizationIntegration | None:
    return (
        await db.execute(
            select(OrganizationIntegration).where(
                OrganizationIntegration.org_id == org_id,
                OrganizationIntegration.provider_key == provider_key,
            )
        )
    ).scalars().first()


@router.get("/organizations/{org_id}/integrations")
async def list_integrations(
    ctx: OrgContext = Depends(require_permission("integrations.manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(OrganizationIntegration).where(OrganizationIntegration.org_id == ctx.org_id)
        )
    ).scalars().all()
    by_key = {row.provider_key: row for row in rows}
    platforms = _platform_provider_statuses()
    items = [_integration_out(p, by_key.get(str(p.get("key")))).model_dump(mode="json") for p in platforms]
    return {"items": items}


def _catalogue_keys() -> set[str]:
    return {str(p.get("key")) for p in _platform_provider_statuses()}


@router.put("/organizations/{org_id}/integrations/{provider_key}", response_model=IntegrationOut)
async def save_integration(
    provider_key: str,
    payload: IntegrationUpdateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("integrations.manage")),
    db: AsyncSession = Depends(get_db),
) -> IntegrationOut:
    platforms = _platform_provider_statuses()
    platform = next((p for p in platforms if str(p.get("key")) == provider_key), None)
    if platform is None:
        raise ProblemError(404, "provider_not_found", "Provider not found", "Unknown integration provider key.")
    row = await _get_integration_row(db, ctx.org_id, provider_key)
    now = datetime.now(UTC)
    existing_secrets: dict[str, str] = {}
    if row is not None and row.secret_ref:
        try:
            data = json.loads(decrypt_value(row.secret_ref, purpose=_SECRET_PURPOSE))
            if isinstance(data, dict):
                existing_secrets = {str(k): str(v) for k, v in data.items()}
        except Exception:
            existing_secrets = {}
    new_secrets = dict(existing_secrets)
    for key, secret in payload.secrets.items():
        if secret == "":
            new_secrets.pop(key, None)
        else:
            new_secrets[key] = secret
    encrypted_ref = (
        encrypt_value(json.dumps(new_secrets, separators=(",", ":")), purpose=_SECRET_PURPOSE)
        if new_secrets
        else None
    )
    enabled = True if payload.enabled is None else bool(payload.enabled)
    if row is None:
        row = OrganizationIntegration(
            org_id=ctx.org_id,
            provider_key=provider_key,
            category=str(_PROVIDER_META.get(provider_key, {}).get("category", "threat_intelligence")),
            status=IntegrationStatus.CONFIGURED.value if enabled else IntegrationStatus.DISABLED.value,
            secret_ref=encrypted_ref,
            config=dict(payload.config),
        )
        db.add(row)
    else:
        row.config = dict(payload.config)
        row.secret_ref = encrypted_ref
        row.status = IntegrationStatus.CONFIGURED.value if enabled else IntegrationStatus.DISABLED.value
    await db.flush()
    out = _integration_out(platform, row)
    # Persist the computed state so listings agree with the response.
    row.status = out.status
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user" if ctx.user_id else "api_key",
        actor_id=ctx.user_id or ctx.principal.api_key_id,
        action="integration.updated",
        resource_type="organization_integration",
        resource_id=row.id,
        metadata={"provider_key": provider_key, "status": out.status, "secret_fields": sorted(new_secrets.keys())},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return out


@router.post("/organizations/{org_id}/integrations/{provider_key}/test", response_model=IntegrationTestResult)
async def test_integration(
    provider_key: str,
    request: Request,
    ctx: OrgContext = Depends(require_permission("integrations.manage")),
    db: AsyncSession = Depends(get_db),
) -> IntegrationTestResult:
    platforms = _platform_provider_statuses()
    platform = next((p for p in platforms if str(p.get("key")) == provider_key), None)
    if platform is None:
        raise ProblemError(404, "provider_not_found", "Provider not found", "Unknown integration provider key.")
    row = await _get_integration_row(db, ctx.org_id, provider_key)
    out = _integration_out(platform, row)
    now = datetime.now(UTC)
    if out.status in {"configured"} and str(platform.get("status")) == "configured":
        result = IntegrationTestResult(
            ok=True,
            status="configured",
            latency_ms=0,
            message="Provider is configured at deployment level. No billable probe or lookup was executed.",
            tested_at=now,
        )
        if row is not None:
            row.last_tested_at = now
            row.last_test_result = result.model_dump(mode="json")
    elif out.status == "disabled":
        result = IntegrationTestResult(
            ok=False, status="disabled", latency_ms=0, message="Provider is disabled; enable it before testing.", tested_at=now
        )
    else:
        missing = out.missing_fields or out.required_fields
        result = IntegrationTestResult(
            ok=False,
            status="not_configured",
            latency_ms=0,
            message="Provider credentials are not configured: " + (", ".join(missing) if missing else "deployment configuration required"),
            tested_at=now,
        )
        if row is not None:
            row.last_tested_at = now
            row.last_test_result = result.model_dump(mode="json")
    return result


@router.delete("/organizations/{org_id}/integrations/{provider_key}", status_code=status.HTTP_204_NO_CONTENT)
async def disconnect_integration(
    provider_key: str,
    request: Request,
    ctx: OrgContext = Depends(require_permission("integrations.manage")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    row = await _get_integration_row(db, ctx.org_id, provider_key)
    if row is None:
        raise ProblemError(404, "integration_not_found", "Integration not found", "No integration is configured for this provider.")
    row.secret_ref = None
    row.config = {}
    row.status = IntegrationStatus.DISABLED.value
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user" if ctx.user_id else "api_key",
        actor_id=ctx.user_id or ctx.principal.api_key_id,
        action="integration.disconnected",
        resource_type="organization_integration",
        resource_id=row.id,
        metadata={"provider_key": provider_key},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Audit logs
# ---------------------------------------------------------------------------


def _parse_dt(value: str | None, field_name: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProblemError(422, "validation_error", "Request validation failed", f"{field_name} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _audit_filters(
    ctx: OrgContext,
    action: str | None,
    actor_id: uuid.UUID | None,
    resource_type: str | None,
    resource_id: uuid.UUID | None,
    from_value: str | None,
    to_value: str | None,
):
    conditions = [AuditLog.org_id == ctx.org_id]
    if action:
        conditions.append(AuditLog.action == action)
    if actor_id:
        conditions.append(AuditLog.actor_id == actor_id)
    if resource_type:
        conditions.append(AuditLog.resource_type == resource_type)
    if resource_id:
        conditions.append(AuditLog.resource_id == resource_id)
    start = _parse_dt(from_value, "from")
    end = _parse_dt(to_value, "to")
    if start:
        conditions.append(AuditLog.created_at >= start)
    if end:
        conditions.append(AuditLog.created_at < end)
    return conditions


@router.get("/organizations/{org_id}/audit-logs")
async def list_audit_logs(
    action: str | None = Query(None),
    actor_id: uuid.UUID | None = Query(None),
    resource_type: str | None = Query(None),
    resource_id: uuid.UUID | None = Query(None),
    from_value: str | None = Query(None, alias="from"),
    to_value: str | None = Query(None, alias="to"),
    cursor: str | None = Query(None),
    limit: int | None = Query(None),
    ctx: OrgContext = Depends(require_permission("audit.read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    conditions = _audit_filters(ctx, action, actor_id, resource_type, resource_id, from_value, to_value)
    lim = clamp_limit(limit)
    offset = int(decode_cursor(cursor).get("o", 0))
    total = int((await db.execute(select(func.count(AuditLog.id)).where(*conditions))).scalar_one())
    rows = (
        await db.execute(
            select(AuditLog).where(*conditions).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(lim)
        )
    ).scalars().all()
    items = [
        AuditLogOut(
            id=row.id,
            org_id=row.org_id,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            metadata_redacted=row.metadata_redacted or {},
            request_id=row.request_id,
            created_at=row.created_at,
        ).model_dump(mode="json")
        for row in rows
    ]
    page = page_payload(items, offset=offset, limit=lim, total=total)
    return page


def _csv_safe(value: Any) -> str:
    text_value = "" if value is None else str(value)
    if text_value and text_value[0] in {"=", "+", "-", "@", "\t", "\r"}:
        text_value = "'" + text_value
    return text_value


@router.get("/organizations/{org_id}/audit-logs/export")
async def export_audit_logs(
    format: str = Query("csv", pattern="^(csv|jsonl)$"),
    from_value: str | None = Query(None, alias="from"),
    to_value: str | None = Query(None, alias="to"),
    ctx: OrgContext = Depends(require_permission("audit.read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    conditions = _audit_filters(ctx, None, None, None, None, from_value, to_value)
    rows = (
        await db.execute(
            select(AuditLog).where(*conditions).order_by(AuditLog.created_at.asc(), AuditLog.id.asc()).limit(10000)
        )
    ).scalars().all()
    if format == "jsonl":
        body = "\n".join(
            json.dumps(
                {
                    "id": str(row.id),
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "actor_type": row.actor_type,
                    "actor_id": str(row.actor_id) if row.actor_id else None,
                    "action": row.action,
                    "resource_type": row.resource_type,
                    "resource_id": str(row.resource_id) if row.resource_id else None,
                    "metadata": row.metadata_redacted or {},
                    "request_id": row.request_id,
                },
                separators=(",", ":"),
            )
            for row in rows
        )
        media = "application/jsonl"
        filename = "audit-logs.jsonl"
    else:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "created_at", "actor_type", "actor_id", "action", "resource_type", "resource_id", "request_id", "metadata"])
        for row in rows:
            writer.writerow(
                [
                    _csv_safe(row.id),
                    _csv_safe(row.created_at.isoformat() if row.created_at else ""),
                    _csv_safe(row.actor_type),
                    _csv_safe(row.actor_id),
                    _csv_safe(row.action),
                    _csv_safe(row.resource_type),
                    _csv_safe(row.resource_id),
                    _csv_safe(row.request_id),
                    _csv_safe(json.dumps(row.metadata_redacted or {}, separators=(",", ":"))),
                ]
            )
        body = buffer.getvalue()
        media = "text/csv; charset=utf-8"
        filename = "audit-logs.csv"
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


def _api_key_out(row: ApiKey) -> ApiKeyOut:
    now = datetime.now(UTC)
    revoked = row.revoked_at is not None
    expired = False
    if row.expires_at is not None:
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        expired = expires <= now
    status_value = "revoked" if revoked else ("expired" if expired else "active")
    return ApiKeyOut(
        id=row.id,
        name=row.name,
        key_prefix=row.key_prefix,
        scopes=list(row.scopes or []),
        status=status_value,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        created_by_user_id=row.created_by_user_id,
        created_at=row.created_at,
        last_used_at=row.last_used_at,
    )


@router.get("/organizations/{org_id}/api-keys")
async def list_api_keys(
    ctx: OrgContext = Depends(require_permission("api_keys.manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(ApiKey).where(ApiKey.org_id == ctx.org_id).order_by(ApiKey.created_at.desc())
        )
    ).scalars().all()
    items = [_api_key_out(row).model_dump(mode="json") for row in rows]
    return {"items": items, "next_cursor": None, "has_more": False}


@router.post("/organizations/{org_id}/api-keys", status_code=status.HTTP_201_CREATED, response_model=ApiKeyCreateResponse)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    ctx: OrgContext = Depends(require_permission("api_keys.manage")),
    db: AsyncSession = Depends(get_db),
) -> ApiKeyCreateResponse:
    if ctx.is_api_key:
        raise ProblemError(403, "user_session_required", "Interactive user session required", "API keys cannot create other API keys.")
    enforce_step_up(ctx, destructive=True)
    invalid = [scope for scope in payload.scopes if scope not in API_KEY_ALLOWED_SCOPES]
    if invalid:
        raise ProblemError(
            422,
            "validation_error",
            "Request validation failed",
            "One or more API key scopes are not permitted.",
            errors=[{"field": "scopes", "code": "invalid_scope", "message": f"Unsupported scope(s): {', '.join(invalid)}"}],
        )
    expires_at = payload.expires_at
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            raise ProblemError(422, "validation_error", "Request validation failed", "expires_at must be in the future.")
    generated = generate_api_key()
    row = ApiKey(
        org_id=ctx.org_id,
        name=payload.name,
        key_prefix=generated.prefix,
        key_hash=generated.key_hash,
        scopes=sorted(set(payload.scopes)),
        expires_at=expires_at,
        created_by_user_id=ctx.user_id,
    )
    db.add(row)
    await db.flush()
    record_audit(
        db,
        org_id=ctx.org_id,
        actor_type="user",
        actor_id=ctx.user_id,
        action="api_key.created",
        resource_type="api_key",
        resource_id=row.id,
        metadata={"name": row.name, "prefix": row.key_prefix, "scopes": row.scopes},
        request_id=request_id_from(request),
        ip_hash=request_ip_hash(request),
    )
    base = _api_key_out(row)
    return ApiKeyCreateResponse(**base.model_dump(), api_key=generated.full_key)


@router.delete("/organizations/{org_id}/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    ctx: OrgContext = Depends(require_permission("api_keys.manage")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    row = await db.get(ApiKey, key_id)
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "api_key_not_found", "API key not found", "No API key with this identifier exists.")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        record_audit(
            db,
            org_id=ctx.org_id,
            actor_type="user" if ctx.user_id else "api_key",
            actor_id=ctx.user_id or ctx.principal.api_key_id,
            action="api_key.revoked",
            resource_type="api_key",
            resource_id=row.id,
            metadata={"prefix": row.key_prefix},
            request_id=request_id_from(request),
            ip_hash=request_ip_hash(request),
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# System health
# ---------------------------------------------------------------------------


@router.get("/organizations/{org_id}/system-health", response_model=SystemHealthResponse)
async def system_health(
    ctx: OrgContext = Depends(require_any_permission("org.manage", "audit.read")),
    db: AsyncSession = Depends(get_db),
) -> SystemHealthResponse:
    settings = get_settings()
    now = datetime.now(UTC)
    components: dict[str, ComponentHealth] = {}
    started = time.perf_counter()
    try:
        await db.execute(text("SELECT 1"))
        components["database"] = ComponentHealth(
            status="ok", enabled=True, latency_ms=int((time.perf_counter() - started) * 1000), detail="Connection healthy"
        )
    except Exception:
        components["database"] = ComponentHealth(status="error", enabled=True, detail="Database check failed")

    celery_enabled = bool(settings.celery_enabled)
    components["queue"] = ComponentHealth(
        status="ok" if celery_enabled else "disabled",
        enabled=celery_enabled,
        detail="Celery worker queue enabled" if celery_enabled else "Celery is disabled; investigations run via inline/background execution.",
    )
    sandbox_configured = bool(
        (settings.sandbox_fetch_url and settings.sandbox_file_url and settings.sandbox_qr_url)
    )
    components["sandbox"] = ComponentHealth(
        status="ok" if sandbox_configured else "disabled",
        enabled=sandbox_configured,
        detail="Sandbox service URLs configured" if sandbox_configured else "Sandbox services are not configured.",
    )
    components["object_storage"] = ComponentHealth(
        status="ok" if settings.storage_backend in {"local", "s3"} else "error",
        enabled=True,
        detail=f"Storage backend: {settings.storage_backend}",
    )
    llm_enabled = bool(settings.llm_enabled)
    components["llm"] = ComponentHealth(
        status="ok" if llm_enabled else "disabled",
        enabled=llm_enabled,
        detail=(
            f"LLM provider={settings.llm_provider} model={settings.llm_model or 'unset'}"
            if llm_enabled
            else "LLM features are disabled; deterministic planning is used."
        ),
    )

    providers: list[ProviderHealth] = []
    for platform in _platform_provider_statuses():
        providers.append(
            ProviderHealth(
                provider_key=str(platform.get("key")),
                status=str(platform.get("status") or "not_configured"),
                enabled=bool(platform.get("enabled", False)),
                configured=bool(platform.get("configured", False)),
            )
        )
    overall = "ok"
    if any(c.status == "error" for c in components.values()):
        overall = "degraded"
    return SystemHealthResponse(
        status=overall,  # type: ignore[arg-type]
        checked_at=now,
        environment=settings.normalized_env,
        components=components,
        providers=providers,
        last_maintenance_at=None,
    )
