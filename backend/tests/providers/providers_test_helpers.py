"""Uniquely named helpers for provider tests (avoids cross-directory conftest import clashes)."""

from __future__ import annotations

from typing import Any

import httpx


class SleepRecorder:
    """Async no-op sleep that records requested delays."""

    def __init__(self) -> None:
        self.calls: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.calls.append(float(delay))


class RequestLog:
    """Collects requests seen by a ``httpx.MockTransport`` handler."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def record(self, request: httpx.Request) -> None:
        self.requests.append(request)

    @property
    def count(self) -> int:
        return len(self.requests)


def json_response(
    payload: Any,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(status_code, json=payload, headers=headers)


def text_response(text: str, status_code: int = 200, content_type: str = "text/plain") -> httpx.Response:
    return httpx.Response(status_code, text=text, headers={"content-type": content_type})
