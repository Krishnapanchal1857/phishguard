"""Authentication and user schemas (docs/05 §3)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import ConfigDict, EmailStr, Field, field_validator

from schemas.common import ORMModel, StrictModel


class NotificationPreferences(StrictModel):
    security_alerts: bool = True
    approval_updates: bool = True
    investigation_updates: bool = True
    product_updates: bool = False
    email_notifications: bool = False


DEFAULT_NOTIFICATION_PREFERENCES = NotificationPreferences().model_dump()


class RegisterRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field(min_length=1, max_length=200)
    organization_name: str | None = Field(default=None, min_length=1, max_length=200)

    @field_validator("full_name", "organization_name")
    @classmethod
    def _strip_text(cls, value: str | None) -> str | None:
        if value is None:
            return value
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


class RegisterResponse(StrictModel):
    user_id: uuid.UUID
    verification_required: bool = True
    dev_verification_token: str | None = None


class VerifyEmailRequest(StrictModel):
    token: str = Field(min_length=16, max_length=512)


class ResendVerificationRequest(StrictModel):
    email: EmailStr


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, max_length=64)


class ForgotPasswordRequest(StrictModel):
    email: EmailStr


class ResetPasswordRequest(StrictModel):
    token: str = Field(min_length=16, max_length=512)
    new_password: str = Field(min_length=12, max_length=256)


class MfaVerifyRequest(StrictModel):
    code: str = Field(min_length=4, max_length=64)

    @field_validator("code")
    @classmethod
    def _strip_code(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


class StepUpRequest(StrictModel):
    password: str = Field(min_length=1, max_length=256)
    mfa_factor: str | None = Field(default=None, max_length=20)
    code: str | None = Field(default=None, max_length=64)


class UserPublic(ORMModel):
    id: uuid.UUID
    email: str
    full_name: str
    status: str
    email_verified: bool = False
    mfa_enabled: bool = False


class OrganizationSummary(StrictModel):
    id: uuid.UUID
    name: str
    slug: str
    role: str


class AuthResponse(StrictModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserPublic
    organizations: list[OrganizationSummary] = []


class VerifyEmailResponse(StrictModel):
    user: UserPublic
    organization: OrganizationSummary
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_cookie_set: bool = True


class RefreshResponse(StrictModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class StepUpResponse(StrictModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    auth_time: datetime


class MfaEnrollResponse(StrictModel):
    otp_auth_url: str
    recovery_codes: list[str]


class SessionOut(StrictModel):
    id: uuid.UUID
    created_at: datetime
    last_used_at: datetime | None = None
    expires_at: datetime
    revoked_at: datetime | None = None
    current: bool = False
    user_agent: str | None = None


class SessionListResponse(StrictModel):
    items: list[SessionOut] = []


class UserMe(StrictModel):
    id: uuid.UUID
    email: str
    full_name: str
    status: str
    email_verified: bool
    email_verified_at: datetime | None = None
    mfa_enabled: bool
    organizations: list[OrganizationSummary] = []
    preferences: NotificationPreferences
    created_at: datetime
    last_login_at: datetime | None = None


class UserUpdateRequest(StrictModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    preferences: NotificationPreferences | None = None

    @field_validator("full_name")
    @classmethod
    def _strip_name(cls, value: str | None) -> str | None:
        if value is None:
            return value
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned
