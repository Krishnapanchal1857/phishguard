"""Shared schema primitives."""

from __future__ import annotations

from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict

T = TypeVar("T")

RoleKey = Literal[
    "owner",
    "org_admin",
    "security_manager",
    "analyst",
    "approver",
    "member",
    "viewer",
]


class StrictModel(BaseModel):
    """Request base: reject unknown fields."""

    model_config = ConfigDict(extra="forbid")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ErrorIssue(BaseModel):
    field: str
    code: str
    message: str


class ProblemDetail(BaseModel):
    type: str
    title: str
    status: int
    detail: str | None = None
    instance: str
    code: str
    request_id: str
    errors: list[ErrorIssue] = []


class Page(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    has_more: bool = False


class MessageResponse(BaseModel):
    message: str


class StatusResponse(BaseModel):
    status: str
