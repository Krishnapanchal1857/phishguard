"""Response action catalogue, approvals and idempotent action executors.

Implements docs/03 §3.2, §4.3 and docs/05 §8. Approval alone never means an action
was executed: the Action Service re-validates the approved row immediately before
execution and a separate verification step reads back the resulting state.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import get_settings
from api.errors import ProblemError
from database.models import (
    ApprovalRequest,
    Evidence,
    Incident,
    Indicator,
    Investigation,
    Notification,
    OrganizationMember,
    ResponseAction,
    Role,
    User,
    WatchlistEntry,
)
from database.models.enums import ActionPolicyMode, ApprovalStatus, ResponseActionStatus
from services.audit import record_audit, sanitize_metadata
from services.evidence import record_event
from services.investigations import iso
from services.notifications import create_notification

POLICY_VERSION = "v1"
APPROVAL_TTL_HOURS = 24
MAX_APPROVAL_TTL_HOURS = 24 * 7
MAX_TARGET_CHARS = 500

# ---------------------------------------------------------------------------
# Catalogue (docs/03 §3.2 / docs/02 §11)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActionSpec:
    action_type: str
    label: str
    description: str
    policy_mode: str
    target_type: str
    requires_target_ref: bool = False
    requires_step_up: bool = False
    destructive: bool = False
    org_wide: bool = False
    required_approvals: int = 1
    connector: str | None = None
    auto_executable: bool = True


ACTION_CATALOGUE: dict[str, ActionSpec] = {
    "generate_report": ActionSpec(
        action_type="generate_report",
        label="Generate investigation report",
        description="Build the deterministic JSON report from persisted evidence and store it.",
        policy_mode=ActionPolicyMode.AUTO.value,
        target_type="investigation",
    ),
    "notify_internal": ActionSpec(
        action_type="notify_internal",
        label="Notify internal responders",
        description="Create in-app notifications for selected organization roles.",
        policy_mode=ActionPolicyMode.AUTO.value,
        target_type="organization",
    ),
    "watchlist_add_private": ActionSpec(
        action_type="watchlist_add_private",
        label="Add indicator to private watchlist",
        description="Add an organization indicator to the private org watchlist.",
        policy_mode=ActionPolicyMode.AUTO.value,
        target_type="indicator",
        requires_target_ref=True,
    ),
    "watchlist_remove_private": ActionSpec(
        action_type="watchlist_remove_private",
        label="Remove indicator from private watchlist",
        description="Remove an organization indicator from the private org watchlist.",
        policy_mode=ActionPolicyMode.AUTO.value,
        target_type="indicator",
        requires_target_ref=True,
    ),
    "incident_create": ActionSpec(
        action_type="incident_create",
        label="Open incident",
        description="Create an incident record for the linked investigation.",
        policy_mode=ActionPolicyMode.AUTO.value,
        target_type="organization",
    ),
    "public_threat_report": ActionSpec(
        action_type="public_threat_report",
        label="Submit public threat report",
        description="Submit indicator details to an external community/provider connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="investigation",
        connector="public_threat_report",
        auto_executable=False,
    ),
    "domain_block": ActionSpec(
        action_type="domain_block",
        label="Block domain on org blocklist",
        description="Add the domain to the organization's DNS/proxy blocklist connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="domain",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        org_wide=True,
        connector="domain_block",
        auto_executable=False,
    ),
    "dns_change": ActionSpec(
        action_type="dns_change",
        label="Change DNS zone record",
        description="Apply a DNS zone change through the organization's DNS connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="dns_record",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        org_wide=True,
        connector="dns_change",
        auto_executable=False,
    ),
    "firewall_change": ActionSpec(
        action_type="firewall_change",
        label="Change firewall rule",
        description="Apply a firewall/security-group rule change through the org connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="firewall_rule",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        org_wide=True,
        connector="firewall_change",
        auto_executable=False,
    ),
    "mailbox_quarantine": ActionSpec(
        action_type="mailbox_quarantine",
        label="Quarantine mailbox message",
        description="Move a message to quarantine through the organization's mail connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="mailbox_message",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        connector="mailbox_quarantine",
        auto_executable=False,
    ),
    "mailbox_delete": ActionSpec(
        action_type="mailbox_delete",
        label="Delete mailbox message",
        description="Soft-delete a message through the organization's mail connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="mailbox_message",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        connector="mailbox_delete",
        auto_executable=False,
    ),
    "account_disable": ActionSpec(
        action_type="account_disable",
        label="Disable identity account",
        description="Disable an account through the organization's identity provider connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="account",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        org_wide=True,
        required_approvals=2,
        connector="account_disable",
        auto_executable=False,
    ),
    "external_communication": ActionSpec(
        action_type="external_communication",
        label="Send external communication",
        description="Send an approved message to an external recipient through a configured connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="external_recipient",
        requires_target_ref=True,
        requires_step_up=True,
        destructive=True,
        connector="external_communication",
        auto_executable=False,
    ),
    "ticket_create": ActionSpec(
        action_type="ticket_create",
        label="Create ITSM ticket",
        description="Create a ticket in a configured ITSM connector.",
        policy_mode=ActionPolicyMode.APPROVAL.value,
        target_type="ticket",
        requires_step_up=False,
        connector="ticket_create",
        auto_executable=False,
    ),
}

PUBLIC_CATALOGUE: tuple[dict[str, Any], ...] = tuple(
    {
        "action_type": spec.action_type,
        "label": spec.label,
        "description": spec.description,
        "policy_mode": spec.policy_mode,
        "target_type": spec.target_type,
        "requires_target_ref": spec.requires_target_ref,
        "requires_step_up": spec.requires_step_up,
        "required_approvals": spec.required_approvals,
        "org_wide": spec.org_wide,
        "connector_required": spec.connector is not None,
    }
    for spec in ACTION_CATALOGUE.values()
)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _json_hash(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


async def _user_ref(session: AsyncSession, user_id: uuid.UUID | None) -> dict[str, Any] | None:
    if user_id is None:
        return None
    user = await session.get(User, user_id)
    if user is None:
        return {"id": str(user_id), "display_name": None, "email": None}
    return {
        "id": str(user.id),
        "display_name": (user.full_name or "").strip() or user.email,
        "email": user.email,
    }


def _approval_payload(row: ApprovalRequest) -> dict[str, Any]:
    preview = row.canonical_preview or {}
    return {
        "id": str(row.id),
        "status": row.status,
        "required_permission": row.required_permission,
        "required_approvals": int((preview.get("required_approvals") or 1)),
        "approvals_received": int((preview.get("approvals_received") or 0)),
        "requires_step_up": bool(preview.get("requires_step_up", False)),
        "org_wide": bool(preview.get("org_wide", False)),
        "canonical_preview": preview,
        "action_version": int(row.action_version),
        "policy_version": row.policy_version,
        "expires_at": iso(row.expires_at),
        "decided_by": str(row.decided_by) if row.decided_by else None,
        "decided_at": iso(row.decided_at),
        "decision_reason": row.decision_reason,
        "requested_by_user_id": str(row.requested_by_user_id) if row.requested_by_user_id else None,
        "version": int(row.version or 1),
        "created_at": iso(row.created_at),
    }


async def serialize_action(session: AsyncSession, action: ResponseAction, *, message: str | None = None) -> dict[str, Any]:
    approvals = (
        await session.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.response_action_id == action.id)
            .order_by(ApprovalRequest.created_at.asc(), ApprovalRequest.id.asc())
        )
    ).scalars().all()
    pending = next((a for a in approvals if a.status == ApprovalStatus.PENDING.value), None)
    latest = pending or (approvals[-1] if approvals else None)
    requester: dict[str, Any] | None = None
    if action.requested_by_user_id is not None:
        requester = await _user_ref(session, action.requested_by_user_id)
    elif action.requested_by_agent_run_id is not None:
        requester = {
            "id": str(action.requested_by_agent_run_id),
            "display_name": "Decision & Response Agent",
            "kind": "agent",
        }
    spec = ACTION_CATALOGUE.get(action.action_type)
    expires_at = None
    if pending is not None:
        expires_at = iso(pending.expires_at)
    elif approvals:
        expires_at = iso(approvals[-1].expires_at)
    out: dict[str, Any] = {
        "id": str(action.id),
        "organization_id": str(action.org_id),
        "investigation_id": str(action.investigation_id) if action.investigation_id else None,
        "incident_id": str(action.incident_id) if action.incident_id else None,
        "action_type": action.action_type,
        "label": spec.label if spec else action.action_type,
        "target": {"type": action.target_type, "value": action.target_value},
        "target_type": action.target_type,
        "target_value": action.target_value,
        "parameters": action.parameters or {},
        "reason": (action.parameters or {}).get("reason"),
        "policy_mode": action.policy_mode,
        "status": action.status,
        "idempotency_key": action.idempotency_key,
        "required_approvals": int(action.required_approvals),
        "approvals_received": int(action.approvals_received),
        "approved_by": str(action.approved_by) if action.approved_by else None,
        "approved_at": iso(action.approved_at),
        "executed_at": iso(action.executed_at),
        "verification_status": action.verification_status,
        "verification_details": action.verification_details,
        "failure_code": action.failure_code,
        "version": int(action.version or 1),
        "requested_by": requester,
        "requested_at": iso(action.created_at),
        "created_at": iso(action.created_at),
        "updated_at": iso(action.updated_at or action.created_at),
        "expires_at": expires_at,
        "requires_step_up": bool(spec.requires_step_up) if spec else False,
        "connector_configured": False if (spec and spec.connector) else True,
        "approval": _approval_payload(latest) if latest is not None else None,
        "approvals": [_approval_payload(a) for a in approvals],
        "execution": {
            "attempts": 1 if action.executed_at is not None or action.failure_code else 0,
            "executed_at": iso(action.executed_at),
            "verification_status": action.verification_status,
            "failure_code": action.failure_code,
        },
        "message": message,
    }
    return out


def _preview(
    *,
    spec: ActionSpec,
    action_type: str,
    target_type: str,
    target_value: str,
    parameters: dict[str, Any],
    reason: str | None,
    required_approvals: int,
) -> dict[str, Any]:
    return sanitize_metadata(
        {
            "action_type": action_type,
            "label": spec.label,
            "policy_mode": spec.policy_mode,
            "policy_version": POLICY_VERSION,
            "target": {"type": target_type, "value": target_value},
            "parameters": parameters,
            "reason": reason,
            "requires_step_up": bool(spec.requires_step_up),
            "org_wide": bool(spec.org_wide),
            "destructive": bool(spec.destructive),
            "required_approvals": int(required_approvals),
            "approvals_received": 0,
            "summary": f"{spec.label}: {target_type} '{target_value[:160]}'",
        }
    )


# ---------------------------------------------------------------------------
# Request creation
# ---------------------------------------------------------------------------


_DOMAIN_RE = __import__("re").compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")


def _clean_target_value(spec: ActionSpec, raw: str | None) -> str:
    value = (raw or "").strip()
    if not value:
        raise ProblemError(
            422,
            "invalid_action_target",
            "Invalid action target",
            f"Action '{spec.action_type}' requires a target reference.",
        )
    if len(value) > MAX_TARGET_CHARS or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ProblemError(422, "invalid_action_target", "Invalid action target", "Target is invalid or too long.")
    if spec.target_type == "domain":
        value = value.lower().strip(".")
        if value.startswith("http://") or value.startswith("https://"):
            from urllib.parse import urlsplit

            value = (urlsplit(value).hostname or "").lower().strip(".")
        if not _DOMAIN_RE.match(value) or len(value) > 253:
            raise ProblemError(422, "invalid_action_target", "Invalid action target", "Target must be a valid domain name.")
    return value


def _derive_idempotency_key(org_id: uuid.UUID, investigation_id: uuid.UUID | None, spec: ActionSpec, target_type: str, target_value: str, reason: str | None, parameters: dict[str, Any]) -> str:
    digest = _json_hash(
        {
            "org": str(org_id),
            "investigation": str(investigation_id) if investigation_id else None,
            "action_type": spec.action_type,
            "target_type": target_type,
            "target_value": target_value,
            "reason": reason or "",
            "parameters": sanitize_metadata(parameters),
        }
    )[:24]
    key = f"{org_id.hex}:{spec.action_type}:{digest}"
    return key[:140]


async def request_action(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation_id: uuid.UUID | None,
    action_type: str,
    requested_by_user_id: uuid.UUID | None = None,
    requested_by_agent_run_id: uuid.UUID | None = None,
    target_ref: str | None = None,
    reason: str | None = None,
    parameters: dict[str, Any] | None = None,
    ttl_hours: int | None = None,
    actor_user_id: uuid.UUID | None = None,
) -> tuple[ResponseAction, bool]:
    """Create a response action intent (idempotent). Returns (action, created)."""
    spec = ACTION_CATALOGUE.get(action_type)
    if spec is None:
        raise ProblemError(
            422,
            "invalid_action_type",
            "Unsupported action type",
            "This action type is not in the response catalogue and is rejected by default.",
        )
    if (requested_by_user_id is None) == (requested_by_agent_run_id is None):
        raise ValueError("exactly one requester (user or agent run) is required")
    investigation: Investigation | None = None
    if investigation_id is not None:
        investigation = await session.get(Investigation, investigation_id)
        if investigation is None or investigation.org_id != org_id:
            raise ProblemError(404, "investigation_not_found", "Investigation not found", "No investigation with this identifier exists in the active organization.")
    params = sanitize_metadata(dict(parameters or {}))
    clean_reason = (reason or "").strip()[:1000] or None
    if clean_reason:
        params["reason"] = clean_reason

    target_type = spec.target_type
    target_value: str
    if action_type == "generate_report":
        if investigation is None:
            raise ProblemError(422, "invalid_action_target", "Invalid action target", "generate_report requires an investigation.")
        target_value = str(investigation.id)
    elif action_type == "notify_internal":
        target_value = str(org_id)
        params.setdefault("roles", ["owner", "org_admin", "security_manager"])
    elif action_type == "incident_create":
        target_value = str(org_id)
        if investigation is not None:
            params.setdefault("investigation_id", str(investigation.id))
            params.setdefault("title", investigation.title[:200] or "Investigation incident")
        params.setdefault("title", "Incident")
        params.setdefault("severity", "high")
    elif action_type in {"watchlist_add_private", "watchlist_remove_private"}:
        ref = (target_ref or params.get("indicator_id") or "").strip()
        indicator: Indicator | None = None
        if ref:
            try:
                indicator = await session.get(Indicator, uuid.UUID(ref))
            except (ValueError, TypeError):
                indicator = None
            if indicator is None:
                value = str(params.get("value") or ref)
                itype = str(params.get("indicator_type") or "domain")
                from services.evidence import upsert_indicator

                indicator = await upsert_indicator(session, org_id=org_id, indicator_type=itype, value=value)
        if indicator is None or indicator.org_id != org_id:
            raise ProblemError(422, "invalid_action_target", "Invalid action target", "A valid organization indicator is required.")
        target_type = "indicator"
        target_value = str(indicator.id)
        params["indicator_id"] = str(indicator.id)
        params["indicator_type"] = indicator.indicator_type
        params["value"] = indicator.display_value
    elif action_type == "domain_block":
        derived = target_ref or params.get("domain")
        if not derived and investigation is not None:
            # Derive from the investigation's most recent domain evidence/indicator.
            from services.evidence import upsert_indicator  # noqa: F401 - documentation only

            indicator = (
                await session.execute(
                    select(Indicator)
                    .join(Evidence, Evidence.indicator_id == Indicator.id)
                    .where(Evidence.investigation_id == investigation.id, Indicator.indicator_type == "domain")
                    .order_by(Evidence.created_at.asc())
                    .limit(1)
                )
            ).scalars().first()
            if indicator is not None:
                derived = indicator.value_normalized
        target_value = _clean_target_value(spec, derived)
        params["domain"] = target_value
    else:
        target_value = _clean_target_value(spec, target_ref or params.get("target") or params.get("recipient"))
        if action_type == "external_communication":
            params["recipient"] = target_value
        if action_type == "account_disable" and str(params.get("scope") or "").lower() == "org":
            spec = ActionSpec(**{**spec.__dict__, "required_approvals": 2, "org_wide": True})

    required_approvals = int(spec.required_approvals) if spec.policy_mode == ActionPolicyMode.APPROVAL.value else 1
    idempotency_key = _derive_idempotency_key(org_id, investigation_id, spec, target_type, target_value, clean_reason, params)
    existing = (
        await session.execute(select(ResponseAction).where(ResponseAction.idempotency_key == idempotency_key))
    ).scalars().first()
    if existing is not None:
        return existing, False

    now = utcnow()
    if spec.policy_mode == ActionPolicyMode.APPROVAL.value:
        status_value = ResponseActionStatus.AWAITING_APPROVAL.value
    else:
        status_value = ResponseActionStatus.PROPOSED.value
    action = ResponseAction(
        org_id=org_id,
        investigation_id=investigation_id,
        requested_by_user_id=requested_by_user_id,
        requested_by_agent_run_id=requested_by_agent_run_id,
        action_type=action_type,
        target_type=target_type,
        target_value=target_value,
        parameters=params,
        policy_mode=spec.policy_mode,
        status=status_value,
        idempotency_key=idempotency_key,
        required_approvals=required_approvals,
        approvals_received=0,
        version=1,
    )
    session.add(action)
    await session.flush()

    if spec.policy_mode == ActionPolicyMode.APPROVAL.value:
        ttl = APPROVAL_TTL_HOURS if ttl_hours is None else max(1, min(MAX_APPROVAL_TTL_HOURS, int(ttl_hours)))
        approval = ApprovalRequest(
            org_id=org_id,
            response_action_id=action.id,
            requested_by_user_id=requested_by_user_id,
            status=ApprovalStatus.PENDING.value,
            required_permission="response.approve",
            canonical_preview=_preview(
                spec=spec,
                action_type=action_type,
                target_type=target_type,
                target_value=target_value,
                parameters=params,
                reason=clean_reason,
                required_approvals=required_approvals,
            ),
            action_version=int(action.version),
            policy_version=POLICY_VERSION,
            expires_at=now + timedelta(hours=ttl),
            version=1,
        )
        session.add(approval)
        await session.flush()
        if investigation_id is not None:
            await record_event(
                session,
                org_id=org_id,
                investigation_id=investigation_id,
                event_type="approval.requested",
                payload={
                    "approval_id": str(approval.id),
                    "action_id": str(action.id),
                    "action_type": action_type,
                    "target_type": target_type,
                    "status": approval.status,
                    "expires_at": iso(approval.expires_at),
                    "summary_code": "approval_requested",
                },
            )
    record_audit(
        session,
        org_id=org_id,
        actor_type="user" if actor_user_id else "system",
        actor_id=actor_user_id or requested_by_user_id,
        action="response_action.requested",
        resource_type="response_action",
        resource_id=action.id,
        metadata={
            "action_type": action_type,
            "target_type": target_type,
            "target_value": target_value[:200],
            "policy_mode": spec.policy_mode,
            "investigation_id": str(investigation_id) if investigation_id else None,
        },
    )
    return action, True


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------


def _convert_step_up_error(exc: ProblemError) -> ProblemError:
    if exc.code == "approval_forbidden":
        return exc
    return ProblemError(403, "approval_forbidden", "Approval not permitted", exc.detail or "Recent authentication is required to approve this action.")


async def _load_action_for_update(session: AsyncSession, org_id: uuid.UUID, action_id: uuid.UUID) -> ResponseAction:
    action = await session.get(ResponseAction, action_id)
    if action is None or action.org_id != org_id:
        raise ProblemError(404, "action_not_found", "Response action not found", "No response action with this identifier exists in the active organization.")
    return action


async def _pending_approval(session: AsyncSession, action_id: uuid.UUID) -> ApprovalRequest | None:
    return (
        await session.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.response_action_id == action_id,
                ApprovalRequest.status == ApprovalStatus.PENDING.value,
            )
        )
    ).scalars().first()


async def _expire_pending(session: AsyncSession, action: ResponseAction, approval: ApprovalRequest, now: datetime) -> None:
    approval.status = ApprovalStatus.EXPIRED.value
    approval.decided_at = now
    approval.decision_reason = "Approval request expired"
    approval.version = int(approval.version or 1) + 1
    if action.status in {ResponseActionStatus.PROPOSED.value, ResponseActionStatus.AWAITING_APPROVAL.value}:
        action.status = ResponseActionStatus.EXPIRED.value
        action.failure_code = "approval_expired"
        action.version = int(action.version or 1) + 1
    record_audit(
        session,
        org_id=action.org_id,
        actor_type="system",
        action="response_action.expired",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type, "approval_id": str(approval.id)},
    )
    if action.investigation_id is not None:
        await record_event(
            session,
            org_id=action.org_id,
            investigation_id=action.investigation_id,
            event_type="action.updated",
            payload={
                "action_id": str(action.id),
                "action_type": action.action_type,
                "status": action.status,
                "summary_code": "approval_expired",
            },
        )


async def expire_due_approvals(
    session: AsyncSession, *, org_id: uuid.UUID | None = None, investigation_id: uuid.UUID | None = None
) -> int:
    """Mark overdue pending approvals (and their actions) as expired. Returns count."""
    now = utcnow()
    stmt = (
        select(ApprovalRequest, ResponseAction)
        .join(ResponseAction, ResponseAction.id == ApprovalRequest.response_action_id)
        .where(ApprovalRequest.status == ApprovalStatus.PENDING.value)
    )
    if org_id is not None:
        stmt = stmt.where(ApprovalRequest.org_id == org_id)
    if investigation_id is not None:
        stmt = stmt.where(ResponseAction.investigation_id == investigation_id)
    rows = (await session.execute(stmt)).all()
    expired = 0
    for approval, action in rows:
        expires = _as_utc(approval.expires_at)
        if expires is not None and expires <= now:
            await _expire_pending(session, action, approval, now)
            expired += 1
    if expired:
        await session.flush()
    return expired


async def approve_action(
    session: AsyncSession,
    *,
    action_id: uuid.UUID,
    actor: Any,
    expected_version: int,
    reason: str | None = None,
    request_id: str | None = None,
    ip_hash: str | None = None,
) -> tuple[ResponseAction, str]:
    """Approve a pending action with compare-and-set, separation of duties and step-up."""
    from api.deps import enforce_step_up

    action = await _load_action_for_update(session, actor.org_id, action_id)
    if not actor.principal.is_user or actor.user_id is None:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "Approval decisions require an interactive user session; API keys cannot approve.")
    if "response.approve" not in actor.permissions:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "You do not have permission to approve response actions.")
    approval = await _pending_approval(session, action.id)
    if approval is None:
        if action.status == ResponseActionStatus.EXPIRED.value or action.failure_code == "approval_expired":
            raise ProblemError(409, "approval_expired", "Approval expired", "This approval request has expired and cannot be approved.")
        raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "This action has no pending approval request.")
    if int(expected_version) != int(action.version):
        raise ProblemError(409, "version_conflict", "Version conflict", "The action was modified by another request. Reload and try again.")
    now = utcnow()
    expires = _as_utc(approval.expires_at)
    if expires is not None and expires <= now:
        await _expire_pending(session, action, approval, now)
        await session.commit()
        raise ProblemError(409, "approval_expired", "Approval expired", "This approval request has expired and cannot be approved.")
    if action.status != ResponseActionStatus.AWAITING_APPROVAL.value:
        raise ProblemError(409, "invalid_state_transition", "Invalid state transition", f"Action in status '{action.status}' cannot be approved.")
    # Separation of duties: the human requester (directly or via the approval row) cannot approve.
    if action.requested_by_user_id is not None and action.requested_by_user_id == actor.user_id:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "Separation of duties: you requested this action and cannot approve it.")
    if approval.requested_by_user_id is not None and approval.requested_by_user_id == actor.user_id and action.requested_by_agent_run_id is None:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "Separation of duties: you requested this approval and cannot decide it.")
    # A target/policy/action-version change invalidates prior approvals.
    if int(approval.action_version) != int(action.version):
        raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "The action changed after this approval was requested; a fresh approval request is required.")
    # The same approver cannot satisfy multiple required approvals.
    prior = (
        await session.execute(
            select(func.count(ApprovalRequest.id)).where(
                ApprovalRequest.response_action_id == action.id,
                ApprovalRequest.status == ApprovalStatus.APPROVED.value,
                ApprovalRequest.action_version == action.version,
                ApprovalRequest.decided_by == actor.user_id,
            )
        )
    ).scalar_one()
    if int(prior or 0) > 0:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "A second, different approver is required for this action.")

    spec = ACTION_CATALOGUE.get(action.action_type)
    needs_step_up = bool((approval.canonical_preview or {}).get("requires_step_up")) or bool(spec and spec.requires_step_up)
    if needs_step_up:
        try:
            enforce_step_up(actor, destructive=True)
        except ProblemError as exc:
            raise _convert_step_up_error(exc) from exc

    approval.status = ApprovalStatus.APPROVED.value
    approval.decided_by = actor.user_id
    approval.decided_at = now
    approval.decision_reason = (reason or "").strip()[:1000] or None
    approval.version = int(approval.version or 1) + 1
    approvals_received = int(action.approvals_received or 0) + 1
    action.approvals_received = approvals_received
    action.approved_by = actor.user_id
    action.approved_at = action.approved_at or now
    action.version = int(action.version or 1) + 1
    message: str
    if approvals_received < int(action.required_approvals or 1):
        # Open the next pending approval for a different approver.
        preview = dict(approval.canonical_preview or {})
        preview["approvals_received"] = approvals_received
        preview["required_approvals"] = int(action.required_approvals)
        next_approval = ApprovalRequest(
            org_id=action.org_id,
            response_action_id=action.id,
            requested_by_user_id=approval.requested_by_user_id,
            status=ApprovalStatus.PENDING.value,
            required_permission="response.approve",
            canonical_preview=preview,
            action_version=int(action.version),
            policy_version=POLICY_VERSION,
            expires_at=now + timedelta(hours=APPROVAL_TTL_HOURS),
            version=1,
        )
        session.add(next_approval)
        action.status = ResponseActionStatus.AWAITING_APPROVAL.value
        message = (
            f"Approval recorded ({approvals_received}/{int(action.required_approvals)}). "
            "A second, different approver is still required before execution."
        )
        await session.flush()
    else:
        action.status = ResponseActionStatus.APPROVED.value
        message = "Action approved. Execution will be scheduled; approval alone does not mean the action was executed."
    record_audit(
        session,
        org_id=action.org_id,
        actor_type="user",
        actor_id=actor.user_id,
        action="response_action.approved",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type, "approval_id": str(approval.id), "approvals_received": approvals_received},
        request_id=request_id,
        ip_hash=ip_hash,
    )
    if action.investigation_id is not None:
        await record_event(
            session,
            org_id=action.org_id,
            investigation_id=action.investigation_id,
            event_type="approval.decided",
            payload={
                "approval_id": str(approval.id),
                "action_id": str(action.id),
                "action_type": action.action_type,
                "decision": "approved",
                "status": action.status,
                "approvals_received": approvals_received,
                "required_approvals": int(action.required_approvals),
                "summary_code": "approval_approved",
            },
        )
    return action, message


async def reject_action(
    session: AsyncSession,
    *,
    action_id: uuid.UUID,
    actor: Any,
    expected_version: int,
    reason: str,
    request_id: str | None = None,
    ip_hash: str | None = None,
) -> tuple[ResponseAction, str]:
    action = await _load_action_for_update(session, actor.org_id, action_id)
    if not actor.principal.is_user or actor.user_id is None:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "Rejection decisions require an interactive user session; API keys cannot decide approvals.")
    if "response.approve" not in actor.permissions:
        raise ProblemError(403, "approval_forbidden", "Approval not permitted", "You do not have permission to reject response actions.")
    clean_reason = (reason or "").strip()
    if not clean_reason:
        raise ProblemError(422, "validation_error", "Request validation failed", "A rejection reason is required.")
    approval = await _pending_approval(session, action.id)
    if approval is None:
        raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "This action has no pending approval request.")
    if int(expected_version) != int(action.version):
        raise ProblemError(409, "version_conflict", "Version conflict", "The action was modified by another request. Reload and try again.")
    now = utcnow()
    expires = _as_utc(approval.expires_at)
    if expires is not None and expires <= now:
        await _expire_pending(session, action, approval, now)
        await session.commit()
        raise ProblemError(409, "approval_expired", "Approval expired", "This approval request has expired.")
    if action.status != ResponseActionStatus.AWAITING_APPROVAL.value:
        raise ProblemError(409, "invalid_state_transition", "Invalid state transition", f"Action in status '{action.status}' cannot be rejected.")
    approval.status = ApprovalStatus.REJECTED.value
    approval.decided_by = actor.user_id
    approval.decided_at = now
    approval.decision_reason = clean_reason[:1000]
    approval.version = int(approval.version or 1) + 1
    action.status = ResponseActionStatus.REJECTED.value
    action.version = int(action.version or 1) + 1
    record_audit(
        session,
        org_id=action.org_id,
        actor_type="user",
        actor_id=actor.user_id,
        action="response_action.rejected",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type, "approval_id": str(approval.id), "reason": clean_reason[:200]},
        request_id=request_id,
        ip_hash=ip_hash,
    )
    if action.investigation_id is not None:
        await record_event(
            session,
            org_id=action.org_id,
            investigation_id=action.investigation_id,
            event_type="approval.decided",
            payload={
                "approval_id": str(approval.id),
                "action_id": str(action.id),
                "action_type": action.action_type,
                "decision": "rejected",
                "status": action.status,
                "summary_code": "approval_rejected",
            },
        )
    return action, "Action rejected. No execution will be scheduled."


async def cancel_action(
    session: AsyncSession,
    *,
    action_id: uuid.UUID,
    actor: Any,
    expected_version: int | None = None,
    request_id: str | None = None,
    ip_hash: str | None = None,
) -> ResponseAction:
    action = await _load_action_for_update(session, actor.org_id, action_id)
    if expected_version is not None and int(expected_version) != int(action.version):
        raise ProblemError(409, "version_conflict", "Version conflict", "The action was modified by another request. Reload and try again.")
    not_executed = {
        ResponseActionStatus.PROPOSED.value,
        ResponseActionStatus.AWAITING_APPROVAL.value,
        ResponseActionStatus.APPROVED.value,
    }
    if action.status not in not_executed:
        raise ProblemError(
            409,
            "invalid_state_transition",
            "Invalid state transition",
            "Only actions that have not started executing can be cancelled; request a compensating action instead.",
        )
    is_requester = actor.user_id is not None and action.requested_by_user_id == actor.user_id
    if not is_requester and "response.approve" not in actor.permissions:
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "Only the requester or an approver can cancel this action.")
    now = utcnow()
    approval = await _pending_approval(session, action.id)
    if approval is not None:
        approval.status = ApprovalStatus.CANCELLED.value
        approval.decided_at = now
        approval.decision_reason = "Action cancelled before execution"
        approval.version = int(approval.version or 1) + 1
    action.status = ResponseActionStatus.CANCELLED.value
    action.failure_code = "cancelled"
    action.version = int(action.version or 1) + 1
    record_audit(
        session,
        org_id=action.org_id,
        actor_type="user" if actor.user_id else "api_key",
        actor_id=actor.user_id or actor.principal.api_key_id,
        action="response_action.cancelled",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type},
        request_id=request_id,
        ip_hash=ip_hash,
    )
    if action.investigation_id is not None:
        await record_event(
            session,
            org_id=action.org_id,
            investigation_id=action.investigation_id,
            event_type="action.updated",
            payload={"action_id": str(action.id), "action_type": action.action_type, "status": action.status, "summary_code": "action_cancelled"},
        )
    await session.flush()
    return action


# ---------------------------------------------------------------------------
# Idempotent executors (internal - only the Action Service calls these)
# ---------------------------------------------------------------------------


async def _exec_generate_report(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    from services.object_storage import get_object_storage
    from services.reports import generate_and_store_report

    investigation = await session.get(Investigation, action.investigation_id)
    if investigation is None or investigation.org_id != action.org_id:
        return False, "investigation_not_found", {"checks": ["investigation_exists"]}
    key = await generate_and_store_report(session, investigation)
    exists = await get_object_storage().exists(key)
    return exists, (None if exists else "report_object_missing"), {"report_object_key": key, "checks": ["object_exists"]}


async def _exec_notify_internal(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    params = action.parameters or {}
    roles = [str(r) for r in (params.get("roles") or ["owner", "org_admin", "security_manager"])]
    rows = (
        await session.execute(
            select(OrganizationMember.user_id, Role.key)
            .join(Role, Role.id == OrganizationMember.role_id)
            .where(OrganizationMember.org_id == action.org_id, OrganizationMember.status == "active")
        )
    ).all()
    recipients = sorted({str(uid) for uid, role_key in rows if role_key in roles})
    title = str(params.get("title") or "Phishing investigation requires attention")[:200]
    body = str(params.get("body") or "A phishing investigation finished with findings that need attention.")[:1000]
    link = f"/investigations/{action.investigation_id}" if action.investigation_id else None
    created = 0
    for uid in recipients:
        notification = create_notification(
            session,
            org_id=action.org_id,
            user_id=uuid.UUID(uid),
            notification_type="response_action",
            title=title,
            body=body,
            link=link,
        )
        session.add(notification)
        created += 1
    await session.flush()
    ids = (
        await session.execute(
            select(func.count(Notification.id)).where(
                Notification.org_id == action.org_id,
                Notification.notification_type == "response_action",
                Notification.link == link if link else Notification.link.is_(None),
            )
        )
    ).scalar_one()
    ok = created > 0 and int(ids or 0) > 0
    return ok, (None if ok else "no_notification_rows"), {"notifications_created": created, "roles": roles, "checks": ["notification_row_exists"]}


async def _exec_watchlist_add(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    params = action.parameters or {}
    try:
        indicator_id = uuid.UUID(str(params.get("indicator_id") or action.target_value))
    except (ValueError, TypeError):
        return False, "invalid_indicator", {"checks": ["indicator_exists"]}
    indicator = await session.get(Indicator, indicator_id)
    if indicator is None or indicator.org_id != action.org_id:
        return False, "indicator_not_found", {"checks": ["indicator_exists"]}
    existing = (
        await session.execute(
            select(WatchlistEntry).where(
                WatchlistEntry.org_id == action.org_id,
                WatchlistEntry.indicator_id == indicator.id,
                WatchlistEntry.removed_at.is_(None),
            )
        )
    ).scalars().first()
    if existing is None:
        now = utcnow()
        entry = WatchlistEntry(
            org_id=action.org_id,
            indicator_id=indicator.id,
            added_by=action.requested_by_user_id,
            reason=str(params.get("reason") or "Added by response action")[:1000],
        )
        session.add(entry)
        await session.flush()
        del now
    row = (
        await session.execute(
            select(WatchlistEntry.id).where(
                WatchlistEntry.org_id == action.org_id,
                WatchlistEntry.indicator_id == indicator.id,
                WatchlistEntry.removed_at.is_(None),
            )
        )
    ).first()
    ok = row is not None
    return ok, (None if ok else "watchlist_row_missing"), {"indicator_id": str(indicator.id), "checks": ["watchlist_row_exists"]}


async def _exec_watchlist_remove(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    params = action.parameters or {}
    try:
        indicator_id = uuid.UUID(str(params.get("indicator_id") or action.target_value))
    except (ValueError, TypeError):
        return False, "invalid_indicator", {"checks": ["indicator_exists"]}
    rows = (
        await session.execute(
            select(WatchlistEntry).where(
                WatchlistEntry.org_id == action.org_id,
                WatchlistEntry.indicator_id == indicator_id,
                WatchlistEntry.removed_at.is_(None),
            )
        )
    ).scalars().all()
    now = utcnow()
    for row in rows:
        row.removed_at = now
    await session.flush()
    remaining = (
        await session.execute(
            select(func.count(WatchlistEntry.id)).where(
                WatchlistEntry.org_id == action.org_id,
                WatchlistEntry.indicator_id == indicator_id,
                WatchlistEntry.removed_at.is_(None),
            )
        )
    ).scalar_one()
    ok = int(remaining or 0) == 0
    return ok, (None if ok else "watchlist_row_present"), {"indicator_id": str(indicator_id), "removed": len(rows), "checks": ["watchlist_row_absent"]}


async def _exec_incident_create(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    params = action.parameters or {}
    investigation = None
    if action.investigation_id is not None:
        investigation = await session.get(Investigation, action.investigation_id)
        if investigation is None or investigation.org_id != action.org_id:
            return False, "investigation_not_found", {"checks": ["incident_row_exists"]}
    existing = (
        await session.execute(
            select(Incident).where(
                Incident.org_id == action.org_id,
                Incident.investigation_id == action.investigation_id,
                Incident.title == str(params.get("title") or "Incident")[:300],
            )
        )
    ).scalars().first()
    if existing is None:
        severity = str(params.get("severity") or "high")
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "high"
        existing = Incident(
            org_id=action.org_id,
            investigation_id=action.investigation_id,
            title=str(params.get("title") or "Incident")[:300],
            severity=severity,
            status="open",
            opened_at=utcnow(),
        )
        session.add(existing)
        await session.flush()
    action.incident_id = existing.id
    row = await session.get(Incident, existing.id)
    ok = row is not None and row.org_id == action.org_id
    return ok, (None if ok else "incident_row_missing"), {"incident_id": str(existing.id), "checks": ["incident_row_exists"]}


async def _exec_connector(session: AsyncSession, action: ResponseAction) -> tuple[bool, str | None, dict[str, Any]]:
    # No live connector is ever simulated: connector-backed actions fail honestly
    # until an authorized organization connector is configured.
    spec = ACTION_CATALOGUE.get(action.action_type)
    return (
        False,
        "connector_not_configured",
        {
            "connector": spec.connector if spec else action.action_type,
            "checks": [],
            "note": "No organization connector is configured for this action; nothing was sent or changed.",
        },
    )


_EXECUTORS = {
    "generate_report": _exec_generate_report,
    "notify_internal": _exec_notify_internal,
    "watchlist_add_private": _exec_watchlist_add,
    "watchlist_remove_private": _exec_watchlist_remove,
    "incident_create": _exec_incident_create,
}


async def execute_action(session: AsyncSession, action: ResponseAction, *, actor_user_id: uuid.UUID | None = None) -> ResponseAction:
    """Execute an approved (or AUTO-proposed) action and independently verify it."""
    if action.status in {
        ResponseActionStatus.EXECUTED.value,
        ResponseActionStatus.VERIFICATION_PENDING.value,
        ResponseActionStatus.VERIFIED.value,
        ResponseActionStatus.VERIFICATION_FAILED.value,
        ResponseActionStatus.FAILED.value,
    }:
        return action
    spec = ACTION_CATALOGUE.get(action.action_type)
    if spec is None:
        action.status = ResponseActionStatus.FAILED.value
        action.failure_code = "invalid_action_type"
        action.version = int(action.version or 1) + 1
        await session.flush()
        return action
    if spec.policy_mode == ActionPolicyMode.APPROVAL.value:
        if action.status != ResponseActionStatus.APPROVED.value:
            raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "Only approved actions can be executed.")
        if int(action.approvals_received) < int(action.required_approvals):
            raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "Required approvals have not been recorded for this action.")
        approval = await _pending_approval(session, action.id)
        if approval is not None:
            raise ProblemError(409, "invalid_state_transition", "Invalid state transition", "A pending approval request still exists for this action.")
    else:
        if action.status != ResponseActionStatus.PROPOSED.value:
            raise ProblemError(409, "invalid_state_transition", "Invalid state transition", f"Action in status '{action.status}' cannot be executed.")

    now = utcnow()
    action.status = ResponseActionStatus.EXECUTING.value
    action.version = int(action.version or 1) + 1
    await session.flush()
    executor = _EXECUTORS.get(action.action_type, _exec_connector)
    try:
        ok, failure_code, details = await executor(session, action)
    except Exception as exc:  # noqa: BLE001 - executor failures become explicit failed rows
        ok, failure_code, details = False, f"executor_error:{type(exc).__name__}", {"error": str(exc)[:300]}
    if not ok:
        # Distinguish "connector not configured" from a verification/execution failure.
        if failure_code == "connector_not_configured":
            action.status = ResponseActionStatus.FAILED.value
            action.failure_code = failure_code
            action.verification_status = None
            action.verification_details = details
            action.executed_at = None
        else:
            action.status = ResponseActionStatus.VERIFICATION_FAILED.value
            action.failure_code = failure_code or "verification_failed"
            action.executed_at = now
            action.verification_status = "failed"
            action.verification_details = details
        action.version = int(action.version or 1) + 1
        await session.flush()
        record_audit(
            session,
            org_id=action.org_id,
            actor_type="user" if actor_user_id else "system",
            actor_id=actor_user_id,
            action="response_action.execution_failed",
            resource_type="response_action",
            resource_id=action.id,
            metadata={"action_type": action.action_type, "failure_code": action.failure_code},
        )
        return action

    action.executed_at = now
    action.verification_status = "passed"
    action.verification_details = details
    action.verification_details = {**details, "verified_at": iso(now)}
    action.failure_code = None
    action.status = ResponseActionStatus.VERIFIED.value
    action.version = int(action.version or 1) + 1
    await session.flush()
    record_audit(
        session,
        org_id=action.org_id,
        actor_type="user" if actor_user_id else "system",
        actor_id=actor_user_id,
        action="response_action.verified",
        resource_type="response_action",
        resource_id=action.id,
        metadata={"action_type": action.action_type, "verification_status": "passed"},
    )
    return action


__all__ = [
    "ACTION_CATALOGUE",
    "APPROVAL_TTL_HOURS",
    "ActionSpec",
    "POLICY_VERSION",
    "PUBLIC_CATALOGUE",
    "approve_action",
    "cancel_action",
    "execute_action",
    "expire_due_approvals",
    "reject_action",
    "request_action",
    "serialize_action",
]
