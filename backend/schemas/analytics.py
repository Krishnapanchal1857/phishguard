"""Schemas for analytics/dashboard query params (lightweight)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class PeriodQuery(BaseModel):
    period: str = Field(default="30d", pattern="^(7d|30d|90d)$")


__all__ = ["PeriodQuery"]
