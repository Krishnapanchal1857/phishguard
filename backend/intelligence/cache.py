"""Provider-result cache: in-memory TTL always, optional Redis tier when configured.

Cache keys include the provider key, a credential-scope fingerprint, the canonical
indicator type and the normalized indicator (docs/06 T-09). Only authoritative
provider verdicts are cached; ``not_configured``/``error``/``rate_limited`` never are.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Awaitable, Callable, Protocol

from schemas.intelligence import ProviderResult

CACHE_KEY_PREFIX = "pg:ti:cache:"


def credential_fingerprint(*credentials: str) -> str:
    """Non-reversible scope id so cache entries never mix credential scopes."""
    material = "|".join(c for c in credentials if c)
    if not material:
        return "anon"
    return hashlib.sha256(f"pg-ti-scope:{material}".encode("utf-8")).hexdigest()[:16]


def make_cache_key(
    provider_key: str,
    credential_scope: str,
    indicator_type: str,
    normalized_indicator: str,
) -> str:
    material = f"{provider_key}|{credential_scope}|{indicator_type}|{normalized_indicator}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def ttl_for_result(result: ProviderResult, cache_ttl: dict[str, int]) -> int:
    """Verdict-specific TTL, bounded by the provider's own ``expires_at`` when earlier."""
    base = int(cache_ttl.get(result.verdict, 0))
    if base <= 0:
        return 0
    if result.expires_at is not None:
        remaining = int((result.expires_at - result.fetched_at).total_seconds())
        if remaining <= 0:
            return 0
        return min(base, remaining)
    return base


class CacheBackend(Protocol):
    async def get(self, key: str) -> str | None: ...
    async def set(self, key: str, value: str, ttl_seconds: int) -> None: ...
    async def delete(self, key: str) -> None: ...
    async def clear(self) -> None: ...
    async def aclose(self) -> None: ...


class InMemoryTTLCache:
    """Bounded in-process TTL cache (safe fallback when Redis is absent/unreachable)."""

    def __init__(self, max_entries: int = 5000, clock: Callable[[], float] | None = None) -> None:
        self._max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._data: dict[str, tuple[float, str]] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, (expires_at, _) in self._data.items() if expires_at <= now]
        for key in expired:
            self._data.pop(key, None)
        while len(self._data) > self._max_entries:
            oldest = next(iter(self._data))
            self._data.pop(oldest, None)

    async def get(self, key: str) -> str | None:
        now = self._clock()
        entry = self._data.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if expires_at <= now:
            self._data.pop(key, None)
            return None
        return value

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        now = self._clock()
        self._prune(now)
        self._data.pop(key, None)
        self._data[key] = (now + float(ttl_seconds), value)
        while len(self._data) > self._max_entries:
            oldest = next(iter(self._data))
            self._data.pop(oldest, None)

    async def delete(self, key: str) -> None:
        self._data.pop(key, None)

    async def clear(self) -> None:
        self._data.clear()

    async def aclose(self) -> None:
        return None

    def __len__(self) -> int:
        return len(self._data)


class RedisTTLCache:
    """Redis hot cache with an always-on in-memory tier.

    Redis failures are swallowed and the in-memory tier answers, so an unavailable
    Redis degrades gracefully instead of breaking investigations.
    """

    def __init__(self, redis_client: Any, fallback: CacheBackend, prefix: str = CACHE_KEY_PREFIX) -> None:
        self._redis = redis_client
        self._fallback = fallback
        self._prefix = prefix
        self.last_backend: str = "memory"

    async def get(self, key: str) -> str | None:
        try:
            value = await self._redis.get(self._prefix + key)
            if value is not None:
                self.last_backend = "redis"
                return str(value)
        except Exception:  # noqa: BLE001 - optional infrastructure
            pass
        value = await self._fallback.get(key)
        if value is not None:
            self.last_backend = "memory"
        return value

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        await self._fallback.set(key, value, ttl_seconds)
        try:
            await self._redis.set(self._prefix + key, value, ex=max(1, int(ttl_seconds)))
        except Exception:  # noqa: BLE001
            pass

    async def delete(self, key: str) -> None:
        await self._fallback.delete(key)
        try:
            await self._redis.delete(self._prefix + key)
        except Exception:  # noqa: BLE001
            pass

    async def clear(self) -> None:
        await self._fallback.clear()

    async def aclose(self) -> None:
        await self._fallback.aclose()
        close = getattr(self._redis, "aclose", None)
        if close is not None:
            try:
                await close()
            except Exception:  # noqa: BLE001
                pass


def create_redis_client(redis_url: str) -> Any | None:
    """Best-effort async Redis client; ``None`` if the optional dependency is absent."""
    try:
        from redis import asyncio as aioredis  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        return None
    try:
        return aioredis.from_url(
            redis_url,
            socket_connect_timeout=0.5,
            socket_timeout=0.5,
            retry_on_timeout=False,
            decode_responses=True,
        )
    except Exception:  # noqa: BLE001
        return None


def build_cache(redis_url: str | None = None, *, max_entries: int = 5000) -> CacheBackend:
    memory = InMemoryTTLCache(max_entries=max_entries)
    if not redis_url:
        return memory
    client = create_redis_client(redis_url)
    if client is None:
        return memory
    return RedisTTLCache(client, memory)


__all__ = [
    "CACHE_KEY_PREFIX",
    "CacheBackend",
    "InMemoryTTLCache",
    "RedisTTLCache",
    "build_cache",
    "create_redis_client",
    "credential_fingerprint",
    "make_cache_key",
    "ttl_for_result",
]
