"""Email delivery (SMTP or local outbox) and in-app notifications.

Provider/integration results are never faked: the local/test outbox is a real, inspectable
sink used for deterministic tests and local development; SMTP is used only when actually
configured through ``SMTP_HOST``.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from email.message import EmailMessage as StdEmailMessage
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from database.base import utcnow
from database.models import Notification, OrganizationMember, Role, User
from schemas.auth import DEFAULT_NOTIFICATION_PREFERENCES

logger = logging.getLogger("phishguard.notifications")

OUTBOX_MAX_MESSAGES = 500


@dataclass
class OutboxMessage:
    to: str
    subject: str
    body: str
    kind: str
    token: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    delivered: bool = False
    error: str | None = None


class Outbox:
    """Thread-safe bounded in-memory mail sink (local/test only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._messages: deque[OutboxMessage] = deque(maxlen=OUTBOX_MAX_MESSAGES)

    def add(self, message: OutboxMessage) -> OutboxMessage:
        with self._lock:
            self._messages.append(message)
        return message

    def messages(self) -> list[OutboxMessage]:
        with self._lock:
            return list(self._messages)

    def latest(self, *, to: str | None = None, kind: str | None = None) -> OutboxMessage | None:
        target = (to or "").strip().lower() or None
        with self._lock:
            items = list(self._messages)
        for message in reversed(items):
            if kind is not None and message.kind != kind:
                continue
            if target is not None and message.to.strip().lower() != target:
                continue
            return message
        return None

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()


_outbox = Outbox()


def get_outbox() -> Outbox:
    return _outbox


def clear_outbox() -> None:
    _outbox.clear()


def _smtp_send_sync(settings: Settings, message: OutboxMessage) -> None:
    email = StdEmailMessage()
    email["From"] = settings.email_from or "no-reply@phishguard.local"
    email["To"] = message.to
    email["Subject"] = message.subject
    email.set_content(message.body)
    timeout = max(1, int(settings.smtp_timeout_seconds))
    if settings.smtp_port == 465:
        with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=timeout) as client:
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(email)
        return
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=timeout) as client:
        if settings.smtp_starttls:
            client.starttls()
        if settings.smtp_username:
            client.login(settings.smtp_username, settings.smtp_password)
        client.send_message(email)


async def send_email(
    *,
    to: str,
    subject: str,
    body: str,
    kind: str,
    token: str | None = None,
    settings: Settings | None = None,
) -> OutboxMessage:
    """Deliver an email through the configured provider, or record it in the local outbox."""
    settings = settings or get_settings()
    provider = settings.resolved_email_provider
    message = OutboxMessage(to=to, subject=subject, body=body, kind=kind, token=token)

    if provider in {"outbox", "memory", "console"}:
        return _outbox.add(message)

    if provider == "smtp":
        if not settings.smtp_host:
            message.error = "smtp_not_configured"
            logger.warning("SMTP provider selected but SMTP_HOST is not configured; email %r kept in outbox", kind)
            return _outbox.add(message)
        try:
            await asyncio.to_thread(_smtp_send_sync, settings, message)
            message.delivered = True
        except Exception as exc:  # pragma: no cover - depends on real SMTP server
            message.error = type(exc).__name__
            logger.warning("SMTP delivery of %r failed: %s", kind, type(exc).__name__)
        return _outbox.add(message)

    message.error = f"provider_{provider}_unavailable"
    logger.warning("Email provider %r is not available in this build; email %r not delivered", provider, kind)
    return _outbox.add(message)


def _frontend_link(settings: Settings, path: str) -> str:
    base = (settings.frontend_base_url or "").rstrip("/")
    return f"{base}{path}"


async def send_verification_email(
    *, to: str, token: str, expires_hours: int, settings: Settings | None = None
) -> OutboxMessage:
    settings = settings or get_settings()
    link = _frontend_link(settings, f"/verify-email?token={token}")
    body = (
        "Welcome to PhishGuard AI.\n\n"
        f"Verify your email address within {expires_hours} hours using this token:\n\n"
        f"Verification token: {token}\n\n"
        f"Or open: {link}\n\n"
        "If you did not create this account you can ignore this email.\n"
    )
    return await send_email(
        to=to, subject="Verify your PhishGuard AI email address", body=body, kind="email_verification", token=token, settings=settings
    )


async def send_password_reset_email(
    *, to: str, token: str, expires_minutes: int, settings: Settings | None = None
) -> OutboxMessage:
    settings = settings or get_settings()
    link = _frontend_link(settings, f"/reset-password?token={token}")
    body = (
        "A password reset was requested for your PhishGuard AI account.\n\n"
        f"This token expires in {expires_minutes} minutes and can be used once:\n\n"
        f"Password reset token: {token}\n\n"
        f"Or open: {link}\n\n"
        "If you did not request this, no action is required; your password is unchanged.\n"
    )
    return await send_email(
        to=to, subject="Reset your PhishGuard AI password", body=body, kind="password_reset", token=token, settings=settings
    )


async def send_password_changed_email(
    *, to: str, settings: Settings | None = None
) -> OutboxMessage:
    settings = settings or get_settings()
    body = (
        "Your PhishGuard AI password was changed and all existing sessions were revoked.\n\n"
        "If you did not make this change, reset your password immediately and contact your organization owner.\n"
    )
    return await send_email(
        to=to, subject="Your PhishGuard AI password was changed", body=body, kind="password_changed", settings=settings
    )


async def send_invitation_email(
    *,
    to: str,
    token: str,
    organization_name: str,
    role_name: str,
    inviter_name: str,
    expires_hours: int,
    settings: Settings | None = None,
) -> OutboxMessage:
    settings = settings or get_settings()
    link = _frontend_link(settings, f"/invitations/accept?token={token}")
    body = (
        f"{inviter_name or 'An administrator'} invited you to join {organization_name} on PhishGuard AI "
        f"with the {role_name} role.\n\n"
        f"This invitation expires in {expires_hours} hours and can be accepted once:\n\n"
        f"Invitation token: {token}\n\n"
        f"Or open: {link}\n"
    )
    return await send_email(
        to=to,
        subject=f"Invitation to join {organization_name} on PhishGuard AI",
        body=body,
        kind="organization_invitation",
        token=token,
        settings=settings,
    )


def notification_preferences(user: User | None) -> dict[str, bool]:
    merged = dict(DEFAULT_NOTIFICATION_PREFERENCES)
    if user is not None and isinstance(user.preferences, dict):
        stored = user.preferences.get("notifications")
        if isinstance(stored, dict):
            for key in merged:
                if key in stored:
                    merged[key] = bool(stored[key])
    # Security-critical categories can never be disabled.
    merged["security_alerts"] = True
    merged["approval_updates"] = True
    return merged


def preference_category(notification_type: str) -> str:
    value = (notification_type or "").lower()
    if "approval" in value:
        return "approval_updates"
    if "security" in value or "audit" in value:
        return "security_alerts"
    if "investigation" in value or "scan" in value:
        return "investigation_updates"
    return "product_updates"


def create_notification(
    db: AsyncSession,
    *,
    org_id: Any,
    user_id: Any,
    notification_type: str,
    title: str,
    body: str,
    link: str | None = None,
) -> Notification:
    """Create an in-app notification (caller commits). Body must contain only a safe summary."""
    notification = Notification(
        org_id=org_id,
        user_id=user_id,
        notification_type=notification_type[:60],
        title=title[:200],
        body=body,
        link=link[:500] if link else None,
    )
    db.add(notification)
    return notification


async def notify_org_members(
    db: AsyncSession,
    *,
    org_id: Any,
    notification_type: str,
    title: str,
    body: str,
    link: str | None = None,
    exclude_user_id: Any | None = None,
    permission: str | None = None,
) -> list[Notification]:
    """Fan out an in-app notification to active org members honoring preferences."""
    stmt = (
        select(OrganizationMember, User)
        .join(User, User.id == OrganizationMember.user_id)
        .where(
            OrganizationMember.org_id == org_id,
            OrganizationMember.status == "active",
            User.status == "active",
        )
    )
    rows = list((await db.execute(stmt)).all())
    members: list[tuple[OrganizationMember, User]] = [(row[0], row[1]) for row in rows]
    if permission:
        from security.rbac import permissions_for_role, sanitize_permissions

        wanted: list[tuple[OrganizationMember, User]] = []
        for member, user in members:
            role = await db.get(Role, member.role_id)
            if role is None:
                continue
            perms = sanitize_permissions(role.permissions) | permissions_for_role(role.key)
            if permission in perms:
                wanted.append((member, user))
        members = wanted
    category = preference_category(notification_type)
    created: list[Notification] = []
    for _member, user in members:
        if exclude_user_id is not None and user.id == exclude_user_id:
            continue
        if category not in {"security_alerts", "approval_updates"}:
            if not notification_preferences(user).get(category, True):
                continue
        created.append(
            create_notification(
                db,
                org_id=org_id,
                user_id=user.id,
                notification_type=notification_type,
                title=title,
                body=body,
                link=link,
            )
        )
    return created
