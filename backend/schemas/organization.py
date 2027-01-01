"""Organization, membership and invitation schemas (docs/05 §10)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal
from zoneinfo import ZoneInfo

from pydantic import EmailStr, Field, field_validator

from schemas.auth import OrganizationSummary
from schemas.common import ORMModel, RoleKey, StrictModel


class OrganizationCreateRequest(StrictModel):
    name: str = Field(min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 2:
            raise ValueError("must be at least 2 characters")
        return cleaned


class RetentionOverrides(StrictModel):
    raw_artifact_days: int | None = Field(default=None, ge=1, le=3650)
    evidence_days: int | None = Field(default=None, ge=1, le=3650)
    agent_execution_days: int | None = Field(default=None, ge=1, le=3650)
    scan_history_days: int | None = Field(default=None, ge=1, le=3650)
    approval_action_days: int | None = Field(default=None, ge=1, le=3650)
    audit_log_days: int | None = Field(default=None, ge=1, le=3650)
    notification_days: int | None = Field(default=None, ge=1, le=3650)
    campaign_days: int | None = Field(default=None, ge=1, le=3650)


class NotificationDefaults(StrictModel):
    security_alerts: bool | None = None
    approval_updates: bool | None = None
    investigation_updates: bool | None = None
    product_updates: bool | None = None
    email_notifications: bool | None = None


class OrganizationUpdateRequest(StrictModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    retention: RetentionOverrides | None = None
    notification_defaults: NotificationDefaults | None = None
    llm_content_policy: Literal["disabled", "redacted_metadata_only", "content_allowed"] | None = None

    @field_validator("name")
    @classmethod
    def _clean_org_name(cls, value: str | None) -> str | None:
        if value is None:
            return value
        cleaned = " ".join(value.split())
        if len(cleaned) < 2:
            raise ValueError("must be at least 2 characters")
        return cleaned

    @field_validator("timezone")
    @classmethod
    def _valid_timezone(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                ZoneInfo(value)
            except Exception as exc:
                raise ValueError("unknown timezone") from exc
        return value


class OrganizationOut(StrictModel):
    id: uuid.UUID
    name: str
    slug: str
    plan: str
    status: str
    settings: dict[str, Any] = {}
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None = None


class UserOrganizationOut(StrictModel):
    id: uuid.UUID
    name: str
    slug: str
    role: str
    plan: str
    status: str
    joined_at: datetime | None = None


class OrganizationListResponse(StrictModel):
    items: list[UserOrganizationOut] = []


class OrganizationMemberOut(StrictModel):
    id: uuid.UUID
    user_id: uuid.UUID
    full_name: str
    email: str | None = None
    role: str
    role_name: str | None = None
    status: str
    joined_at: datetime


class OrganizationMemberListResponse(StrictModel):
    items: list[OrganizationMemberOut] = []


class MemberRoleUpdateRequest(StrictModel):
    role: RoleKey


class InvitationCreateRequest(StrictModel):
    email: EmailStr
    role: RoleKey


class InvitationOut(StrictModel):
    id: uuid.UUID
    email: str
    role: str
    status: str = "pending"
    expires_at: datetime
    created_at: datetime
    invited_by_user_id: uuid.UUID | None = None


class InvitationListResponse(StrictModel):
    items: list[InvitationOut] = []


class InvitationAcceptRequest(StrictModel):
    token: str = Field(min_length=16, max_length=512)


class InvitationAcceptResponse(StrictModel):
    organization: OrganizationSummary
    role: str
    membership_id: uuid.UUID


class OrganizationDeletionRequest(StrictModel):
    confirm: str = Field(min_length=1, max_length=200)


class OrganizationDeletionResponse(StrictModel):
    organization_id: uuid.UUID
    status: str
    deletion_scheduled_for: datetime
    grace_days: int
