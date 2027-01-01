"""Correlation, response, approval and notification tables (docs/04 §2.3)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import (
    GUID,
    Base,
    CreatedAtMixin,
    TZDateTime,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    json_type,
    utcnow,
)
from database.models.enums import (
    ActionPolicyMode,
    ApprovalStatus,
    CampaignStatus,
    IncidentSeverity,
    IncidentStatus,
    ResponseActionStatus,
    check_in,
)


class Campaign(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "campaigns"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=CampaignStatus.OPEN.value)
    confidence: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True, default=0)
    first_seen_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("status", CampaignStatus), name="status_valid"),
        Index("ix_campaigns_org_last_seen", "org_id", "last_seen_at"),
    )


class CampaignIndicator(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "campaign_indicators"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    campaign_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("campaigns.id", ondelete="RESTRICT"), nullable=False
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("indicators.id", ondelete="RESTRICT"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(40), nullable=False, default="member")
    confidence: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=True
    )
    first_seen_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "campaign_id", "indicator_id", "role", name="uq_campaign_indicators_campaign_indicator_role"
        ),
        Index("ix_campaign_indicators_campaign", "campaign_id"),
        Index("ix_campaign_indicators_indicator", "indicator_id"),
        Index("ix_campaign_indicators_org", "org_id"),
    )


class WatchlistEntry(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "watchlist_entries"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("indicators.id", ondelete="RESTRICT"), nullable=False
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    removed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        Index(
            "uq_watchlist_entries_active_indicator",
            "org_id",
            "indicator_id",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
            sqlite_where=text("removed_at IS NULL"),
        ),
        Index("ix_watchlist_entries_org", "org_id"),
    )


class Incident(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incidents"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=True
    )
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("campaigns.id", ondelete="RESTRICT"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default=IncidentSeverity.MEDIUM.value)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=IncidentStatus.OPEN.value)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    opened_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("severity", IncidentSeverity), name="severity_valid"),
        CheckConstraint(check_in("status", IncidentStatus), name="status_valid"),
        Index("ix_incidents_org_status", "org_id", "status"),
        Index("ix_incidents_org_opened", "org_id", "opened_at"),
        Index("ix_incidents_investigation", "investigation_id"),
    )

    investigation: Mapped[Any] = relationship("Investigation")
    campaign: Mapped[Any] = relationship("Campaign")


class ResponseAction(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "response_actions"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=True
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    requested_by_agent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("agent_runs.id", ondelete="RESTRICT"), nullable=True
    )
    action_type: Mapped[str] = mapped_column(String(60), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False)
    target_value: Mapped[str] = mapped_column(Text, nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    policy_mode: Mapped[str] = mapped_column(String(20), nullable=False, default=ActionPolicyMode.APPROVAL.value)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default=ResponseActionStatus.PROPOSED.value)
    idempotency_key: Mapped[str] = mapped_column(String(140), nullable=False, unique=True)
    required_approvals: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    approvals_received: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    verification_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    verification_details: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    failure_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    __table_args__ = (
        CheckConstraint(check_in("policy_mode", ActionPolicyMode), name="policy_mode_valid"),
        CheckConstraint(check_in("status", ResponseActionStatus), name="status_valid"),
        CheckConstraint(
            "(requested_by_user_id IS NOT NULL) <> (requested_by_agent_run_id IS NOT NULL)",
            name="requester_exactly_one",
        ),
        CheckConstraint("required_approvals >= 1", name="required_approvals_positive"),
        Index("ix_response_actions_org_status_created", "org_id", "status", "created_at"),
        Index("ix_response_actions_investigation", "investigation_id"),
        Index("ix_response_actions_incident", "incident_id"),
    )

    approval_requests: Mapped[list[ApprovalRequest]] = relationship(
        "ApprovalRequest", back_populates="response_action"
    )


class ApprovalRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "approval_requests"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    response_action_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("response_actions.id", ondelete="RESTRICT"), nullable=False
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=ApprovalStatus.PENDING.value)
    required_permission: Mapped[str] = mapped_column(
        String(60), nullable=False, default="response.approve"
    )
    canonical_preview: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    action_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    policy_version: Mapped[str] = mapped_column(String(30), nullable=False, default="v1")
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    __table_args__ = (
        CheckConstraint(check_in("status", ApprovalStatus), name="status_valid"),
        Index(
            "uq_approval_requests_one_pending_per_action",
            "response_action_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        Index(
            "ix_approval_requests_pending_org_expires",
            "org_id",
            "expires_at",
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        Index("ix_approval_requests_org_status_created", "org_id", "status", "created_at"),
    )

    response_action: Mapped[ResponseAction] = relationship(
        "ResponseAction", back_populates="approval_requests"
    )
    decided_by_user: Mapped[Any] = relationship("User", foreign_keys=[decided_by])
    requested_by_user: Mapped[Any] = relationship("User", foreign_keys=[requested_by_user_id])


class Notification(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "notifications"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    notification_type: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[str | None] = mapped_column(String(500), nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        Index("ix_notifications_user_read_created", "user_id", "read_at", "created_at"),
        Index("ix_notifications_org", "org_id"),
    )
