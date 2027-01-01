"""Persistence for deterministic risk assessments and evidence binding."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Evidence, Investigation, RiskAssessment
from schemas.detection import Finding
from schemas.risk import RiskAssessmentResult


def _finding_ref(finding: Finding, index: int) -> str:
    for key in ("finding_id", "evidence_id"):
        candidate = finding.payload.get(key)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()[:200]
    return f"{finding.source_name}#{index}"


def serialize_assessment(result: RiskAssessmentResult) -> dict[str, Any]:
    return result.model_dump(mode="json")


async def persist_risk_assessment(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation: Investigation,
    result: RiskAssessmentResult,
    findings: list[Finding] | None = None,
    evidence_rows: list[Evidence] | None = None,
    is_final: bool = False,
) -> RiskAssessment:
    ref_to_evidence: dict[str, str] = {}
    for index, finding in enumerate(findings or []):
        ref_to_evidence[_finding_ref(finding, index)] = ""
    # Bind finding refs to persisted evidence rows by matching index via payload.finding_index.
    for row in evidence_rows or []:
        idx = (row.payload or {}).get("finding_index")
        if isinstance(idx, int) and findings and 0 <= idx < len(findings):
            ref_to_evidence[_finding_ref(findings[idx], idx)] = str(row.id)
        explicit = (row.payload or {}).get("finding_id")
        if isinstance(explicit, str):
            ref_to_evidence[explicit] = str(row.id)

    factors: list[dict[str, Any]] = []
    for category in result.categories:
        item = category.model_dump(mode="json")
        item["evidence_ids"] = [ref_to_evidence.get(ref, "") for ref in category.finding_refs if ref_to_evidence.get(ref)]
        factors.append(item)

    existing = None
    if is_final:
        existing = (
            await session.execute(
                select(RiskAssessment).where(
                    RiskAssessment.investigation_id == investigation.id,
                    RiskAssessment.is_final.is_(True),
                )
            )
        ).scalars().first()
    if existing is not None:
        row = existing
        row.score = float(result.score)
        row.risk_level = str(result.risk_level)
        row.confidence_band = str(result.confidence_band)
        row.uncertainty = result.uncertainty
        row.coverage = result.coverage
        row.provisional = bool(result.provisional)
        row.ml_probability = result.ml_probability
        row.ml_confidence = result.model_confidence
        row.ml_ood = bool(result.ml_ood) if result.ml_probability is not None else None
        row.evidence_reliability = result.evidence_reliability
        row.weights_version = result.weights_version
        row.rules_version = result.rules_version
        row.model_versions = dict(result.model_versions or {})
        row.factors = factors
        row.conflicts = [c.model_dump(mode="json") for c in result.conflicts]
        row.missing_evidence = list(result.missing_evidence)
        row.recommended_actions = list(result.recommended_actions)
        row.applied_floors = [f.model_dump(mode="json") for f in result.applied_floors]
        row.artifact_type = result.artifact_type
        await session.flush()
        return row

    row = RiskAssessment(
        org_id=org_id,
        investigation_id=investigation.id,
        artifact_type=result.artifact_type,
        score=float(result.score),
        risk_level=str(result.risk_level),
        confidence_band=str(result.confidence_band),
        uncertainty=result.uncertainty,
        coverage=result.coverage,
        provisional=bool(result.provisional),
        ml_probability=result.ml_probability,
        ml_confidence=result.model_confidence,
        ml_ood=bool(result.ml_ood) if result.ml_probability is not None else None,
        evidence_reliability=result.evidence_reliability,
        weights_version=result.weights_version,
        rules_version=result.rules_version,
        model_versions=dict(result.model_versions or {}),
        factors=factors,
        conflicts=[c.model_dump(mode="json") for c in result.conflicts],
        missing_evidence=list(result.missing_evidence),
        recommended_actions=list(result.recommended_actions),
        applied_floors=[f.model_dump(mode="json") for f in result.applied_floors],
        is_final=is_final,
    )
    session.add(row)
    await session.flush()
    if is_final:
        investigation.final_risk_assessment_id = row.id
    return row


def risk_summary(row: RiskAssessment | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "assessment_id": str(row.id),
        "score": float(row.score),
        "risk_level": row.risk_level,
        "confidence_band": row.confidence_band,
        "provisional": bool(row.provisional),
        "coverage": float(row.coverage) if row.coverage is not None else None,
        "evidence_reliability": float(row.evidence_reliability) if row.evidence_reliability is not None else None,
        "ml_probability": float(row.ml_probability) if row.ml_probability is not None else None,
        "ml_ood": row.ml_ood,
    }


__all__ = ["persist_risk_assessment", "risk_summary", "serialize_assessment"]
