"""Threat-intelligence lookups with provenance persistence and coverage-gap reporting."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Indicator, Investigation, ThreatIntelligence
from schemas.detection import Finding
from schemas.intelligence import ProviderResult
from services.evidence import upsert_indicator

_FRESHNESS = 0.95


def provider_to_finding(result: ProviderResult, indicator: Indicator, index: int) -> Finding | None:
    """Convert a provider result into a structured finding, preserving gaps honestly."""
    verdict = str(result.verdict).lower()
    label = result.provider_key
    common = {
        "provider_key": label,
        "provider_version": result.provider_version,
        "indicator_type": indicator.indicator_type,
        "indicator": indicator.value_normalized[:500],
        "indicator_id": str(indicator.id) if getattr(indicator, "id", None) else None,
        "verdict": verdict,
        "provider_score": result.score,
        "source_url": result.source_url,
        "fetched_at": result.fetched_at.isoformat() if result.fetched_at else None,
        "cached": bool(result.cached),
        "error_code": result.error_code,
        "summary": result.summary[:500],
    }
    if verdict == "malicious":
        return Finding(
            category="threat_intel",
            severity=0.95,
            reliability=min(1.0, max(0.85, float(result.reliability_hint or 0.85))),
            freshness=_FRESHNESS,
            source_name=f"provider:{label}"[:128],
            title=f"{label} reports the indicator as malicious",
            summary=(result.summary or f"{label} returned a malicious verdict.")[:2000],
            evidence_type="threat_intel",
            payload={**common, "confirmed_malicious": True, "finding_id": f"ti:{label}:{indicator.indicator_type}:{index}"},
            source_reported_at=result.source_reported_at,
        )
    if verdict == "suspicious":
        return Finding(
            category="threat_intel",
            severity=0.62,
            reliability=min(1.0, max(0.6, float(result.reliability_hint or 0.7))),
            freshness=_FRESHNESS,
            source_name=f"provider:{label}"[:128],
            title=f"{label} reports the indicator as suspicious",
            summary=(result.summary or f"{label} returned a suspicious verdict.")[:2000],
            evidence_type="threat_intel",
            payload={**common, "finding_id": f"ti:{label}:{indicator.indicator_type}:{index}"},
            source_reported_at=result.source_reported_at,
        )
    if verdict == "clean":
        return Finding(
            category="threat_intel",
            severity=0.0,
            reliability=min(1.0, max(0.65, float(result.reliability_hint or 0.75))),
            freshness=_FRESHNESS,
            source_name=f"provider:{label}"[:128],
            title=f"{label} reports no malicious evidence for the indicator",
            summary=(result.summary or f"{label} returned a clean verdict.")[:2000],
            evidence_type="threat_intel",
            payload={**common, "finding_id": f"ti:{label}:{indicator.indicator_type}:{index}"},
            is_positive=False,
            is_clean_check=True,
            source_reported_at=result.source_reported_at,
        )
    if verdict in {"unknown", "not_configured", "error", "rate_limited"}:
        return Finding(
            category="threat_intel",
            severity=0.0,
            reliability=0.9,
            freshness=_FRESHNESS,
            source_name=f"provider:{label}"[:128],
            title=f"{label} did not return a usable verdict ({verdict.replace('_', ' ')})",
            summary=(result.summary or f"{label} verdict unavailable: {verdict}.")[:2000],
            evidence_type="coverage_gap",
            payload={**common, "finding_id": f"ti:{label}:{indicator.indicator_type}:{index}"},
            is_positive=False,
            is_coverage_gap=True,
        )
    return None


async def persist_provider_results(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    indicator: Indicator,
    results: list[ProviderResult],
    investigation_id: uuid.UUID | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for index, result in enumerate(results):
        verdict_value = str(result.verdict).lower()
        db_verdict = verdict_value if verdict_value in {"malicious", "suspicious", "clean", "unknown", "not_configured", "error", "rate_limited"} else None
        row = ThreatIntelligence(
            org_id=org_id,
            investigation_id=investigation_id,
            indicator_id=indicator.id,
            provider_key=result.provider_key,
            verdict=db_verdict,
            provider_score=min(100.0, max(0.0, float(result.score))) if result.score is not None else None,
            reliability=min(1.0, max(0.0, float(result.reliability_hint))) if result.reliability_hint is not None else None,
            details={
                "summary": result.summary[:1000],
                "provider_version": result.provider_version,
                "source_url": result.source_url,
                "error_code": result.error_code,
                "rate_limit": result.rate_limit,
                "raw_ref": result.raw_ref,
                "details": result.details,
            },
            raw_object_key=result.raw_ref,
            source_url=result.source_url,
            source_reported_at=result.source_reported_at,
            fetched_at=result.fetched_at or datetime.now(UTC),
            expires_at=result.expires_at,
            cache_hit=bool(result.cached),
            status=verdict_value,
            error_code=result.error_code,
        )
        session.add(row)
        finding = provider_to_finding(result, indicator, index)
        if finding is not None:
            findings.append(finding)
    await session.flush()
    return findings


async def lookup_indicator(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation: Investigation,
    indicator_type: str,
    value: str,
    display_value: str | None = None,
    registry: Any | None = None,
) -> list[Finding]:
    """Query all supporting providers for one indicator and persist every result."""
    indicator = await upsert_indicator(
        session, org_id=org_id, indicator_type=indicator_type, value=value, display_value=display_value
    )
    if indicator is None:
        return []
    if registry is None:
        try:
            from intelligence.registry import get_registry

            registry = get_registry()
        except Exception as exc:  # registry unavailable -> honest gap
            return [
                Finding(
                    category="threat_intel",
                    severity=0.0,
                    reliability=0.9,
                    freshness=_FRESHNESS,
                    source_name="provider:registry",
                    title="Threat-intelligence registry is unavailable",
                    summary=f"Registry could not be initialised ({type(exc).__name__}); no reputation lookup was performed.",
                    evidence_type="coverage_gap",
                    payload={"check": "registry_unavailable", "indicator_type": indicator_type},
                    is_positive=False,
                    is_coverage_gap=True,
                )
            ]
    try:
        results = await registry.lookup(indicator_type, indicator.value_normalized)
    except ValueError as exc:
        return [
            Finding(
                category="threat_intel",
                severity=0.0,
                reliability=0.9,
                freshness=_FRESHNESS,
                source_name="provider:registry",
                title="Indicator could not be normalized for reputation lookup",
                summary=str(exc)[:300],
                evidence_type="coverage_gap",
                payload={"check": "indicator_normalization", "indicator_type": indicator_type},
                is_positive=False,
                is_coverage_gap=True,
            )
        ]
    except Exception as exc:
        return [
            Finding(
                category="threat_intel",
                severity=0.0,
                reliability=0.9,
                freshness=_FRESHNESS,
                source_name="provider:registry",
                title="Threat-intelligence lookup failed unexpectedly",
                summary=f"{type(exc).__name__}: {str(exc)[:200]}",
                evidence_type="coverage_gap",
                payload={"check": "registry_error", "error_type": type(exc).__name__},
                is_positive=False,
                is_coverage_gap=True,
            )
        ]
    if not results:
        return [
            Finding(
                category="threat_intel",
                severity=0.0,
                reliability=0.9,
                freshness=_FRESHNESS,
                source_name="provider:registry",
                title="No configured provider supports this indicator type",
                summary=f"No reputation provider supports lookups for '{indicator_type}'.",
                evidence_type="coverage_gap",
                payload={"check": "no_supporting_provider", "indicator_type": indicator_type},
                is_positive=False,
                is_coverage_gap=True,
            )
        ]
    return await persist_provider_results(
        session, org_id=org_id, indicator=indicator, results=results, investigation_id=investigation.id
    )


__all__ = ["lookup_indicator", "persist_provider_results", "provider_to_finding"]
