"""Grounded investigation report builder and export renderers."""

from __future__ import annotations

import json
import textwrap
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import (
    ApprovalRequest,
    Evidence,
    Indicator,
    Investigation,
    InvestigationEvent,
    ResponseAction,
    RiskAssessment,
    User,
)
from services.evidence import serialize_event
from services.investigations import iso
from services.object_storage import get_object_storage

REPORT_VERSION = "1.0"
MAX_REPORT_EVIDENCE = 200
MAX_REPORT_EVENTS = 250


def _assessment_dict(row: RiskAssessment | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "assessment_id": str(row.id),
        "score": float(row.score),
        "risk_level": row.risk_level,
        "confidence_band": row.confidence_band,
        "uncertainty": float(row.uncertainty) if row.uncertainty is not None else None,
        "coverage": float(row.coverage) if row.coverage is not None else None,
        "provisional": bool(row.provisional),
        "evidence_reliability": float(row.evidence_reliability) if row.evidence_reliability is not None else None,
        "ml_probability": float(row.ml_probability) if row.ml_probability is not None else None,
        "ml_confidence": float(row.ml_confidence) if row.ml_confidence is not None else None,
        "ml_ood": row.ml_ood,
        "weights_version": row.weights_version,
        "rules_version": row.rules_version,
        "model_versions": row.model_versions or {},
        "factors": row.factors or [],
        "conflicts": row.conflicts or [],
        "missing_evidence": row.missing_evidence or [],
        "applied_floors": row.applied_floors or [],
        "recommended_actions": row.recommended_actions or [],
        "is_final": bool(row.is_final),
        "created_at": iso(row.created_at),
    }


async def _load_assessment(session: AsyncSession, investigation: Investigation) -> RiskAssessment | None:
    if investigation.final_risk_assessment_id is not None:
        row = await session.get(RiskAssessment, investigation.final_risk_assessment_id)
        if row is not None and row.org_id == investigation.org_id:
            return row
    return (
        await session.execute(
            select(RiskAssessment)
            .where(RiskAssessment.investigation_id == investigation.id)
            .order_by(RiskAssessment.is_final.desc(), RiskAssessment.created_at.desc())
            .limit(1)
        )
    ).scalars().first()


async def build_report(session: AsyncSession, investigation: Investigation) -> dict[str, Any]:
    """Build the structured report strictly from persisted records."""
    assessment = await _load_assessment(session, investigation)
    evidence_rows = (
        await session.execute(
            select(Evidence)
            .where(Evidence.investigation_id == investigation.id)
            .order_by(Evidence.created_at.asc(), Evidence.id.asc())
            .limit(MAX_REPORT_EVIDENCE)
        )
    ).scalars().all()
    events = (
        await session.execute(
            select(InvestigationEvent)
            .where(InvestigationEvent.investigation_id == investigation.id)
            .order_by(InvestigationEvent.seq.asc())
            .limit(MAX_REPORT_EVENTS)
        )
    ).scalars().all()
    indicators = (
        await session.execute(
            select(Indicator)
            .where(Indicator.org_id == investigation.org_id)
            .where(
                Indicator.id.in_(
                    select(Evidence.indicator_id).where(
                        Evidence.investigation_id == investigation.id,
                        Evidence.indicator_id.is_not(None),
                    )
                )
            )
            .order_by(Indicator.indicator_type.asc(), Indicator.display_value.asc())
            .limit(100)
        )
    ).scalars().all()
    actions = (
        await session.execute(
            select(ResponseAction)
            .where(ResponseAction.investigation_id == investigation.id)
            .order_by(ResponseAction.created_at.asc())
        )
    ).scalars().all()
    approvals = (
        await session.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.response_action_id.in_([a.id for a in actions] or [None]))
            .order_by(ApprovalRequest.created_at.asc())
        )
    ).scalars().all()
    creator = None
    if investigation.created_by is not None:
        user = await session.get(User, investigation.created_by)
        if user is not None:
            creator = {"id": str(user.id), "display_name": user.full_name or user.email}

    evidence_summary = [
        {
            "id": str(row.id),
            "evidence_type": row.evidence_type,
            "category": (row.payload or {}).get("category", row.evidence_type),
            "evidence_kind": (row.payload or {}).get("evidence_kind"),
            "title": row.title,
            "summary": row.summary,
            "source_name": row.source_name,
            "reliability": float(row.reliability) if row.reliability is not None else None,
            "observed_at": iso(row.observed_at),
            "collected_at": iso(row.collected_at),
            "content_sha256": row.content_sha256,
            "evidence_id": str(row.id),
        }
        for row in evidence_rows
    ]
    decision = dict(investigation.decision_json or {})
    verdict = decision.get("outcome") or (
        "provisional" if assessment and assessment.provisional else ("inconclusive" if assessment and assessment.risk_level == "inconclusive" else "determined")
    )
    return {
        "report_version": REPORT_VERSION,
        "generated_at": iso(datetime.now(UTC)),
        "generator": "deterministic",
        "llm_narrative": None,
        "investigation": {
            "id": str(investigation.id),
            "organization_id": str(investigation.org_id),
            "artifact_type": investigation.artifact_type,
            "title": investigation.title,
            "status": investigation.status,
            "priority": investigation.priority,
            "created_by": creator,
            "created_at": iso(investigation.created_at),
            "started_at": iso(investigation.started_at),
            "completed_at": iso(investigation.completed_at),
            "artifact_sha256": investigation.artifact_sha256,
            "plan_round": int(investigation.plan_round or 0),
        },
        "verdict": verdict,
        "decision": {
            "outcome": decision.get("outcome"),
            "summary": decision.get("summary"),
            "risk_level": decision.get("risk_level"),
            "score": decision.get("score"),
            "budget_exhausted": bool(decision.get("budget_exhausted", False)),
            "deadline_exceeded": bool(decision.get("deadline_exceeded", False)),
            "cancelled": bool(decision.get("cancelled", False)),
            "decided_at": decision.get("decided_at"),
        },
        "risk_assessment": _assessment_dict(assessment),
        "missing_evidence": list(assessment.missing_evidence or []) if assessment else [],
        "recommended_actions": list(assessment.recommended_actions or []) if assessment else [],
        "evidence": evidence_summary,
        "evidence_count": len(evidence_summary),
        "evidence_truncated": len(evidence_rows) >= MAX_REPORT_EVIDENCE,
        "indicators": [
            {
                "id": str(row.id),
                "indicator_type": row.indicator_type,
                "value": row.display_value,
                "first_seen_at": iso(row.first_seen_at),
                "last_seen_at": iso(row.last_seen_at),
            }
            for row in indicators
        ],
        "response_actions": [
            {
                "id": str(action.id),
                "action_type": action.action_type,
                "target_type": action.target_type,
                "target_value": action.target_value,
                "policy_mode": action.policy_mode,
                "status": action.status,
                "required_approvals": int(action.required_approvals),
                "approvals_received": int(action.approvals_received),
                "verification_status": action.verification_status,
                "failure_code": action.failure_code,
                "created_at": iso(action.created_at),
                "executed_at": iso(action.executed_at),
            }
            for action in actions
        ],
        "approvals": [
            {
                "id": str(approval.id),
                "response_action_id": str(approval.response_action_id),
                "status": approval.status,
                "required_permission": approval.required_permission,
                "decided_by": str(approval.decided_by) if approval.decided_by else None,
                "decided_at": iso(approval.decided_at),
                "expires_at": iso(approval.expires_at),
            }
            for approval in approvals
        ],
        "timeline": [serialize_event(row) for row in events],
        "timeline_truncated": len(events) >= MAX_REPORT_EVENTS,
    }


async def generate_and_store_report(session: AsyncSession, investigation: Investigation) -> str:
    """Build the report JSON, store it in object storage and return the object key."""
    report = await build_report(session, investigation)
    key = f"orgs/{investigation.org_id.hex}/investigations/{investigation.id.hex}/report.json"
    payload = json.dumps(report, ensure_ascii=False, default=str, separators=(",", ":")).encode("utf-8")
    await get_object_storage().put_bytes(key, payload, "application/json")
    investigation.report_object_key = key
    await session.flush()
    return key


def _pdf_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .encode("latin-1", errors="replace")
        .decode("latin-1")
    )


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a minimal, static, text-only PDF (no scripts, no external assets)."""
    lines: list[str] = []
    title = f"PhishGuard AI - Investigation Report"
    lines.append(title)
    inv = report.get("investigation") or {}
    lines.append(f"Investigation: {inv.get('id', '')}")
    lines.append(f"Title: {inv.get('title', '')}")
    lines.append(f"Artifact type: {inv.get('artifact_type', '')}")
    lines.append(f"Status: {inv.get('status', '')}")
    lines.append(f"Generated: {report.get('generated_at', '')}")
    lines.append(f"Verdict: {report.get('verdict', '')}")
    lines.append("")
    risk = report.get("risk_assessment")
    if risk:
        lines.append("Risk assessment")
        lines.append(f"  Score: {risk.get('score')} ({risk.get('risk_level')})")
        lines.append(f"  Confidence: {risk.get('confidence_band')}  Provisional: {risk.get('provisional')}")
        lines.append(f"  Coverage: {risk.get('coverage')}  Missing evidence: {', '.join(risk.get('missing_evidence') or []) or 'none'}")
    else:
        lines.append("Risk assessment: not available")
    lines.append("")
    lines.append("Recommended actions")
    for item in report.get("recommended_actions") or []:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append(f"Evidence ({report.get('evidence_count', 0)} items)")
    for item in report.get("evidence") or []:
        reliability = item.get("reliability")
        rel_text = f"r={reliability:.2f}" if isinstance(reliability, (int, float)) else "r=n/a"
        lines.append(f"  [{item.get('evidence_kind') or item.get('category') or 'evidence'}] {item.get('title', '')} ({rel_text})")
        summary = str(item.get("summary") or "").strip()
        if summary:
            lines.append(f"      {summary[:220]}")
    lines.append("")
    lines.append("Response actions")
    for action in report.get("response_actions") or []:
        lines.append(f"  - {action.get('action_type')} [{action.get('status')}] target={action.get('target_type')}:{action.get('target_value')} verification={action.get('verification_status')}")
    if not report.get("response_actions"):
        lines.append("  none")
    lines.append("")
    lines.append("Timeline")
    for event in (report.get("timeline") or [])[-60:]:
        data = event.get("data") or {}
        lines.append(f"  #{event.get('seq')} {event.get('event')} {data.get('status') or data.get('phase') or data.get('summary_code') or ''}".rstrip())

    wrapped: list[str] = []
    for raw in lines:
        for piece in textwrap.wrap(raw, width=104, replace_whitespace=False, drop_whitespace=True) or [""]:
            wrapped.append(piece)
    page_height = 792
    top = 752
    leading = 13
    per_page = int((top - 48) / leading)
    pages: list[list[str]] = []
    for start in range(0, max(1, len(wrapped)), per_page):
        pages.append(wrapped[start : start + per_page])

    objects: list[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{4 + i * 2} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii"))
    font_id = 4 + len(pages) * 2
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for index, page_lines in enumerate(pages):
        content_id = 5 + index * 2
        stream_parts = ["BT", "/F1 9.5 Tf", f"1 0 0 1 48 {top} Tm", f"{leading} TL"]
        for line in page_lines:
            stream_parts.append(f"({_pdf_escape(line)}) Tj T*")
        stream_parts.append("ET")
        stream = "\n".join(stream_parts).encode("latin-1", errors="replace")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 {page_height}] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>".encode(
                "ascii"
            )
        )
        objects.append(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream")
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


async def export_report(session: AsyncSession, investigation: Investigation, fmt: str) -> tuple[str, bytes, str, str]:
    """Render and store an export; returns (object_key, bytes, media_type, filename)."""
    report = await build_report(session, investigation)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    if fmt == "pdf":
        data = render_report_pdf(report)
        media_type, ext = "application/pdf", "pdf"
    else:
        data = json.dumps(report, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        media_type, ext = "application/json", "json"
    key = f"orgs/{investigation.org_id.hex}/investigations/{investigation.id.hex}/exports/report-{stamp}.{ext}"
    await get_object_storage().put_bytes(key, data, media_type)
    filename = f"phishguard-report-{investigation.id}.{ext}"
    return key, data, media_type, filename


__all__ = [
    "REPORT_VERSION",
    "build_report",
    "export_report",
    "generate_and_store_report",
    "render_report_pdf",
]
