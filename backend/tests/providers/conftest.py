"""Shared fixtures for provider/intelligence tests (no network is ever used)."""

from __future__ import annotations

import asyncio
from typing import Any, Callable

import httpx
import pytest
from providers_test_helpers import RequestLog, SleepRecorder

from intelligence.cache import InMemoryTTLCache
from intelligence.config import load_settings
from intelligence.rate_limit import InMemoryRateLimiter
from intelligence.registry import ProviderRegistry


@pytest.fixture
def sleep_recorder() -> SleepRecorder:
    return SleepRecorder()


@pytest.fixture
def request_log() -> RequestLog:
    return RequestLog()


@pytest.fixture
def make_registry(sleep_recorder: SleepRecorder):
    """Factory: build an isolated ``ProviderRegistry`` around a mock HTTP handler.

    Usage: ``registry = make_registry(env={...}, handler=fn, cache=..., breaker=...)``.
    Every registry gets its own memory cache/rate limiter/sleep unless injected, so tests
    never share state or touch Redis/Postgres/the network.
    """
    created: list[ProviderRegistry] = []

    def _make(
        *,
        env: dict[str, str] | None = None,
        handler: Callable[[httpx.Request], httpx.Response] | None = None,
        cache: Any | None = None,
        rate_limiter: Any | None = None,
        circuit_breaker: Any | None = None,
        resolver_factory: Any | None = None,
        sleep: Any | None = None,
        **overrides: Any,
    ) -> ProviderRegistry:
        values: dict[str, str] = {"TI_RETRY_BACKOFF_BASE_SECONDS": "0"}
        values.update(env or {})
        settings = overrides.pop("settings", None) or load_settings(values)
        transport = httpx.MockTransport(handler) if handler is not None else None
        registry = ProviderRegistry(
            settings=settings,
            transport=transport,
            cache=cache if cache is not None else InMemoryTTLCache(),
            rate_limiter=rate_limiter if rate_limiter is not None else InMemoryRateLimiter(settings.rate_limits),
            circuit_breaker=circuit_breaker,
            resolver_factory=resolver_factory,
            sleep=sleep if sleep is not None else sleep_recorder,
            **overrides,
        )
        created.append(registry)
        return registry

    yield _make
    for registry in created:
        try:
            asyncio.run(registry.aclose())
        except RuntimeError:  # pragma: no cover - an event loop is still running
            pass
