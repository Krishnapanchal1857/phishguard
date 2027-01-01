"""Schemas for response actions, approvals and incidents."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ResponseActionRequest(BaseModel):
    investigation_id: str | None = None
    action_type: str = Field(min_length=1, max_length=60)
    target_ref: str | None = Field(default=None, max_length=500)
    reason: str | None = Field(default=None, max_length=1000)
    parameters: dict[str, Any] = Field(default_factory=dict)
    ttl_hours: int | None = Field(default=None, ge=1, le=168)


class ApprovalDecisionBody(BaseModel):
    expected_version: int = Field(ge=1)
    reason: str | None = Field(default=None, max_length=1000)


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    investigation_id: str | None = None
    campaign_id: str | None = None
    assignee_id: str | None = None


class IncidentPatchRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    status: str | None = Field(default=None, pattern="^(open|investigating|contained|resolved|closed)$")
    assignee_id: str | None = None
    expected_version: int | None = Field(default=None, ge=1)  # accepted for forward compat; Incident has no version column


__all__ = [
    "ApprovalDecisionBody",
    "IncidentCreateRequest",
    "IncidentPatchRequest",
    "ResponseActionRequest",
]
