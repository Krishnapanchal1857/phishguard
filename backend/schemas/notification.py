"""In-app notification schemas (docs/05 §9)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field

from schemas.common import ORMModel, Page, StrictModel


class NotificationOut(ORMModel):
    id: uuid.UUID
    org_id: uuid.UUID
    notification_type: str
    title: str
    body: str
    link: str | None = None
    read_at: datetime | None = None
    created_at: datetime


class UnreadCountResponse(StrictModel):
    unread_count: int


class ReadAllResponse(StrictModel):
    updated_count: int = Field(ge=0)


class NotificationPage(Page[NotificationOut]):
    pass
