"""Request/response contracts for investigations and scan submissions."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from schemas.common import StrictModel

MessageChannel = Literal["sms", "whatsapp", "rcs", "other"]
FeedbackLabelLiteral = Literal["confirmed_threat", "benign", "unsure"]


def _clean_context(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if len(text) > 2000:
        raise ValueError("context must be at most 2000 characters")
    return text


def _clean_force(value: bool | None) -> bool:
    return bool(value)


class UrlScanRequest(StrictModel):
    url: str = Field(min_length=1, max_length=8192)
    context: str | None = Field(default=None, max_length=2000)
    force: bool = False

    @field_validator("context")
    @classmethod
    def _ctx(cls, value: str | None) -> str | None:
        return _clean_context(value)

    @field_validator("url")
    @classmethod
    def _clean_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("url must not be blank")
        return value


class MessageScanRequest(StrictModel):
    text: str = Field(min_length=1, max_length=5000)
    channel: MessageChannel = "sms"
    sender_hint: str | None = Field(default=None, max_length=80)
    context: str | None = Field(default=None, max_length=2000)
    force: bool = False

    @field_validator("context")
    @classmethod
    def _ctx(cls, value: str | None) -> str | None:
        return _clean_context(value)


class EmailJsonScanRequest(StrictModel):
    raw_email: str = Field(min_length=1, max_length=1_000_000)
    context: str | None = Field(default=None, max_length=2000)
    force: bool = False

    @field_validator("context")
    @classmethod
    def _ctx(cls, value: str | None) -> str | None:
        return _clean_context(value)


class GenericInvestigationCreateRequest(StrictModel):
    artifact_type: Literal["url", "message", "email"]
    artifact: dict[str, Any]
    context: str | None = Field(default=None, max_length=2000)
    force: bool = False

    @field_validator("context")
    @classmethod
    def _ctx(cls, value: str | None) -> str | None:
        return _clean_context(value)


class FeedbackCreateRequest(StrictModel):
    label: FeedbackLabelLiteral
    notes: str | None = Field(default=None, max_length=2000)

    @field_validator("notes")
    @classmethod
    def _notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned[:2000] if cleaned else None


class RescanRequest(StrictModel):
    """Rescan always creates a fresh investigation (force semantics)."""

    context: str | None = Field(default=None, max_length=2000)


class RiskSummary(StrictModel):
    assessment_id: str
    score: float
    risk_level: str
    confidence_band: str
    provisional: bool
    coverage: float | None = None
    evidence_reliability: float | None = None
    ml_probability: float | None = None
    ml_ood: bool | None = None


class InvestigationCreatedBy(StrictModel):
    id: str | None = None
    display_name: str | None = None
    email: str | None = None


class InvestigationResource(StrictModel):
    id: str
    organization_id: str
    artifact_type: str
    title: str
    status: str
    priority: str
    current_phase: str | None = None
    plan_round: int = 0
    reused: bool = False
    created_by: InvestigationCreatedBy | None = None
    created_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    deadline_at: datetime | None = None
    risk: RiskSummary | None = None
    pending_approvals: int = 0
    report_available: bool = False
    event_stream_url: str = ""
    version: int = 1
    artifact_sha256: str | None = None
    error_code: str | None = None


def utc_now() -> datetime:
    return datetime.now(UTC)


__all__ = [
    "EmailJsonScanRequest",
    "FeedbackCreateRequest",
    "GenericInvestigationCreateRequest",
    "InvestigationCreatedBy",
    "InvestigationResource",
    "MessageScanRequest",
    "RescanRequest",
    "RiskSummary",
    "UrlScanRequest",
    "utc_now",
]
