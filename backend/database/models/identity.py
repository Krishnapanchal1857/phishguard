"""Identity, tenancy and governance tables (docs/04 §2.1)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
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
    email_type,
    json_type,
    utcnow,
)
from database.models.enums import (
    ActorType,
    ArtifactType,
    DetectionRuleType,
    IntegrationStatus,
    MemberStatus,
    OrgStatus,
    UserStatus,
    check_in,
)


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), nullable=False, unique=True, index=True)
    plan: Mapped[str] = mapped_column(String(32), nullable=False, default="free")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=OrgStatus.ACTIVE.value)
    settings: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    deleted_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (CheckConstraint(check_in("status", OrgStatus), name="status_valid"),)

    members: Mapped[list[OrganizationMember]] = relationship(
        "OrganizationMember", back_populates="organization"
    )
    invitations: Mapped[list[OrgInvitation]] = relationship(
        "OrgInvitation", back_populates="organization"
    )


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(email_type(), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=UserStatus.ACTIVE.value)
    email_verified_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    mfa_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    mfa_recovery_hashes: Mapped[list[str]] = mapped_column(json_type(), nullable=False, default=list)
    preferences: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)

    __table_args__ = (CheckConstraint(check_in("status", UserStatus), name="status_valid"),)

    memberships: Mapped[list[OrganizationMember]] = relationship(
        "OrganizationMember", back_populates="user"
    )


class Role(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "roles"

    key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    permissions: Mapped[list[str]] = mapped_column(json_type(), nullable=False, default=list)
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class OrganizationMember(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organization_members"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=MemberStatus.ACTIVE.value)
    joined_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("org_id", "user_id", name="uq_organization_members_org_user"),
        CheckConstraint(check_in("status", MemberStatus), name="status_valid"),
        Index("ix_organization_members_user_status", "user_id", "status"),
        Index("ix_organization_members_org_role", "org_id", "role_id"),
    )

    organization: Mapped[Organization] = relationship("Organization", back_populates="members")
    user: Mapped[User] = relationship("User", back_populates="memberships")
    role: Mapped[Role] = relationship("Role", lazy="joined")


class OrgInvitation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "org_invitations"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    email: Mapped[str] = mapped_column(email_type(), nullable=False)
    role_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    invited_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        Index(
            "uq_org_invitations_pending_email",
            "org_id",
            "email",
            unique=True,
            postgresql_where=text("accepted_at IS NULL AND revoked_at IS NULL"),
            sqlite_where=text("accepted_at IS NULL AND revoked_at IS NULL"),
        ),
        Index("ix_org_invitations_org_id", "org_id"),
        Index("ix_org_invitations_email", "email"),
    )

    organization: Mapped[Organization] = relationship("Organization", back_populates="invitations")
    role: Mapped[Role] = relationship("Role", lazy="joined")
    invited_by: Mapped[User | None] = relationship("User")


class EmailVerificationToken(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "email_verification_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    user: Mapped[User] = relationship("User")


class PasswordResetToken(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "password_reset_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    user: Mapped[User] = relationship("User")


class RefreshToken(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "refresh_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    family_id: Mapped[uuid.UUID] = mapped_column(GUID, nullable=False, default=uuid.uuid4)
    auth_time: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    amr: Mapped[list[str]] = mapped_column(json_type(), nullable=False, default=list)
    expires_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        Index("ix_refresh_tokens_user_revoked", "user_id", "revoked_at"),
        Index("ix_refresh_tokens_family", "family_id"),
        Index("ix_refresh_tokens_expires", "expires_at"),
    )

    user: Mapped[User] = relationship("User")


class ApiKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "api_keys"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    key_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    scopes: Mapped[list[str]] = mapped_column(json_type(), nullable=False, default=list)
    expires_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        Index("ix_api_keys_org_revoked", "org_id", "revoked_at"),
        Index("ix_api_keys_key_hash", "key_hash", unique=True),
    )

    organization: Mapped[Organization] = relationship("Organization")
    created_by: Mapped[User | None] = relationship("User")


class OrganizationIntegration(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organization_integrations"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    provider_key: Mapped[str] = mapped_column(String(80), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="threat_intelligence")
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=IntegrationStatus.NOT_CONFIGURED.value
    )
    secret_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    last_tested_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    last_test_result: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)

    __table_args__ = (
        UniqueConstraint("org_id", "provider_key", name="uq_organization_integrations_org_provider"),
        CheckConstraint(check_in("status", IntegrationStatus), name="status_valid"),
        Index("ix_organization_integrations_org_id", "org_id"),
    )


class DetectionRule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "detection_rules"

    org_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True
    )
    rule_key: Mapped[str] = mapped_column(String(120), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(30), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(20), nullable=False)
    language: Mapped[str] = mapped_column(String(10), nullable=False, default="en")
    definition: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    severity: Mapped[float] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=False, default=0.5)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )

    __table_args__ = (
        UniqueConstraint(
            "org_id",
            "rule_key",
            "version",
            name="uq_detection_rules_org_rule_version",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(check_in("rule_type", DetectionRuleType), name="rule_type_valid"),
        CheckConstraint(check_in("artifact_type", ArtifactType), name="artifact_type_valid"),
        Index("ix_detection_rules_org_artifact_enabled", "org_id", "artifact_type", "enabled"),
    )


class AuditLog(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "audit_logs"

    org_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(GUID, nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(GUID, nullable=True)
    metadata_redacted: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("actor_type", ActorType), name="actor_type_valid"),
        Index("ix_audit_logs_org_created", "org_id", "created_at"),
        Index("ix_audit_logs_org_action_created", "org_id", "action", "created_at"),
        Index("ix_audit_logs_resource", "resource_type", "resource_id"),
        Index("ix_audit_logs_actor", "actor_id"),
    )
