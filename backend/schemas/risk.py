"""Pydantic v2 contracts for the deterministic risk engine (docs/02 §8)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


RiskLevel = Literal["low", "guarded", "suspicious", "high", "critical", "inconclusive"]
ConfidenceBand = Literal["high", "medium", "low"]


class RiskCategory(BaseModel):
    """Per-category contribution breakdown."""

    model_config = ConfigDict(extra="forbid")

    category: str = Field(min_length=1, max_length=64)
    weight: float = Field(ge=0.0, le=1.0)
    value: float = Field(ge=0.0, le=1.0, description="Category risk c_c = max(s*r*f), 0 for clean-only")
    contribution: float = Field(ge=0.0, le=1.0, description="weight * value (before normalization)")
    present: bool
    clean: bool = Field(default=False, description="True when category is present only via clean/negative checks")
    finding_refs: list[str] = Field(default_factory=list, max_length=100)


class RiskConflict(BaseModel):
    """A high-reliability positive finding contradicting a high-reliability clean check."""

    model_config = ConfigDict(extra="forbid")

    category: str = Field(min_length=1, max_length=64)
    kind: Literal["positive_vs_clean"] = "positive_vs_clean"
    description: str = Field(min_length=1, max_length=1000)
    positive_ref: str = Field(min_length=1, max_length=256)
    clean_ref: str = Field(min_length=1, max_length=256)
    positive_severity: float = Field(ge=0.0, le=1.0)
    positive_reliability: float = Field(ge=0.0, le=1.0)
    clean_value: float = Field(ge=0.0, le=1.0)
    clean_reliability: float = Field(ge=0.0, le=1.0)


class AppliedFloor(BaseModel):
    """A critical floor rule that raised (or would have raised) the score."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128)
    category: str = Field(min_length=1, max_length=64)
    floor: int = Field(ge=0, le=100)
    finding_refs: list[str] = Field(default_factory=list, max_length=100)
    description: str = Field(min_length=1, max_length=1000)


class RiskAssessmentResult(BaseModel):
    """Output contract of ``detection.risk.engine.assess`` (docs/02 §8.4)."""

    model_config = ConfigDict(extra="forbid")

    artifact_type: str = Field(min_length=1, max_length=32)
    score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    confidence_band: ConfidenceBand
    uncertainty: float = Field(ge=0.0, le=1.0)
    coverage: float = Field(ge=0.0, le=1.0)
    provisional: bool
    ml_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    ml_model_version: str | None = Field(default=None, max_length=128)
    ml_ood: bool = False
    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_reliability: float = Field(ge=0.0, le=1.0)
    categories: list[RiskCategory] = Field(default_factory=list)
    conflicts: list[RiskConflict] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    applied_floors: list[AppliedFloor] = Field(default_factory=list)
    rules_version: str = "v1"
    weights_version: str = "v1"
    model_versions: dict[str, str] = Field(default_factory=dict)
    recommended_actions: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_utc_now)

    # Aliases used across the architecture / API documents.
    @property
    def confidence(self) -> ConfidenceBand:
        return self.confidence_band

    @property
    def ml_confidence(self) -> float | None:
        return self.model_confidence

    @property
    def factors(self) -> list[RiskCategory]:
        return self.categories

    @field_validator("created_at", mode="after")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def model_versions_json(self) -> dict[str, Any]:
        """Small helper for persistence layers that expect a plain dict."""
        return dict(self.model_versions)


__all__ = [
    "AppliedFloor",
    "ConfidenceBand",
    "RiskAssessmentResult",
    "RiskCategory",
    "RiskConflict",
    "RiskLevel",
]
