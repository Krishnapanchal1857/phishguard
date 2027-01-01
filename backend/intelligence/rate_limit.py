"""Token-bucket rate limiting per provider.

In-memory buckets are the default. When ``REDIS_URL`` and the optional ``redis``
package are available, a Redis Lua token bucket is used so limits are shared across
workers; any Redis failure falls back to the in-memory bucket.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .cache import create_redis_client
from .config import DEFAULT_RATE_LIMITS

RATE_KEY_PREFIX = "pg:ti:ratelimit:"

_REDIS_TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local rate = tonumber(ARGV[1]) / 60.0
local burst = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000.0
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil or ts == nil then
  tokens = burst
  ts = now
end
local elapsed = math.max(0.0, now - ts)
tokens = math.min(burst, tokens + elapsed * rate)
local allowed = 0
local retry_ms = 0
if tokens >= cost then
  allowed = 1
  tokens = tokens - cost
else
  if rate > 0 then
    retry_ms = math.ceil(((cost - tokens) / rate) * 1000.0)
  else
    retry_ms = 60000
  end
end
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now))
local ttl_ms = 60000
if rate > 0 then
  ttl_ms = math.ceil((burst / rate) * 1000.0) + 60000
end
redis.call('PEXPIRE', key, ttl_ms)
return {allowed, tostring(tokens), retry_ms}
"""


@dataclass
class RateLimitDecision:
    allowed: bool
    key: str
    remaining: int
    burst: int
    limit_per_minute: int
    retry_after_seconds: float = 0.0
    reset_at: datetime | None = None
    backend: str = "memory"

    def as_rate_limit_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "remaining": self.remaining,
            "reset_at": self.reset_at.isoformat() if self.reset_at else None,
            "limit_per_minute": self.limit_per_minute,
            "burst": self.burst,
        }
        if not self.allowed:
            payload["retry_after_seconds"] = self.retry_after_seconds
        return payload


@dataclass
class TokenBucket:
    rate_per_minute: float
    burst: float
    clock: Callable[[], float] = time.monotonic
    tokens: float = field(init=False)
    updated_at: float = field(init=False)

    def __post_init__(self) -> None:
        self.rate_per_minute = max(0.001, float(self.rate_per_minute))
        self.burst = max(1.0, float(self.burst))
        self.tokens = self.burst
        self.updated_at = self.clock()

    @property
    def rate_per_second(self) -> float:
        return self.rate_per_minute / 60.0

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self.updated_at)
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate_per_second)
        self.updated_at = now

    def acquire(self, cost: float = 1.0) -> tuple[bool, float, float]:
        """Return ``(allowed, remaining_tokens, retry_after_seconds)``."""
        self._refill(self.clock())
        cost = max(0.0, float(cost))
        if self.tokens >= cost:
            self.tokens -= cost
            return True, self.tokens, 0.0
        retry_after = (cost - self.tokens) / self.rate_per_second
        return False, self.tokens, retry_after

    def refill_seconds(self) -> float:
        return max(0.0, (self.burst - self.tokens) / self.rate_per_second)


class InMemoryRateLimiter:
    """Per-provider token buckets held in process memory."""

    def __init__(
        self,
        specs: dict[str, tuple[int, int]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._specs = dict(specs or DEFAULT_RATE_LIMITS)
        self._clock = clock or time.monotonic
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def _spec(self, key: str) -> tuple[int, int]:
        return self._specs.get(key, (30, 10))

    def configure(self, specs: dict[str, tuple[int, int]]) -> None:
        with self._lock:
            self._specs = dict(specs)
            for key, bucket in list(self._buckets.items()):
                if key in self._specs:
                    rpm, burst = self._specs[key]
                    bucket.rate_per_minute = max(0.001, float(rpm))
                    bucket.burst = max(1.0, float(burst))
                    bucket.tokens = min(bucket.tokens, bucket.burst)

    def _bucket(self, key: str) -> TokenBucket:
        bucket = self._buckets.get(key)
        if bucket is None:
            rpm, burst = self._spec(key)
            bucket = TokenBucket(rpm, burst, clock=self._clock)
            self._buckets[key] = bucket
        return bucket

    def acquire(self, key: str, cost: float = 1.0) -> RateLimitDecision:
        with self._lock:
            bucket = self._bucket(key)
            allowed, remaining, retry_after = bucket.acquire(cost)
            rpm, burst = self._spec(key)
            reset_at = datetime.now(timezone.utc) + timedelta(seconds=bucket.refill_seconds())
            return RateLimitDecision(
                allowed=allowed,
                key=key,
                remaining=max(0, int(remaining)),
                burst=burst,
                limit_per_minute=rpm,
                retry_after_seconds=round(retry_after, 3) if not allowed else 0.0,
                reset_at=reset_at,
                backend="memory",
            )

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


class RedisTokenBucketLimiter:
    """Shared Redis token bucket using one atomic Lua script, with memory fallback."""

    def __init__(self, redis_client: Any, specs: dict[str, tuple[int, int]], fallback: InMemoryRateLimiter) -> None:
        self._redis = redis_client
        self._specs = dict(specs)
        self._fallback = fallback
        self.last_backend = "memory"

    def _spec(self, key: str) -> tuple[int, int]:
        return self._specs.get(key, (30, 10))

    def configure(self, specs: dict[str, tuple[int, int]]) -> None:
        self._specs = dict(specs)
        self._fallback.configure(specs)

    async def acquire(self, key: str, cost: float = 1.0) -> RateLimitDecision:
        rpm, burst = self._spec(key)
        if self._redis is not None:
            try:
                raw = await self._redis.eval(
                    _REDIS_TOKEN_BUCKET_LUA,
                    1,
                    RATE_KEY_PREFIX + key,
                    float(rpm),
                    float(burst),
                    float(cost),
                )
                allowed = bool(int(raw[0]))
                remaining = float(raw[1])
                retry_ms = float(raw[2])
                self.last_backend = "redis"
                retry_after = retry_ms / 1000.0
                reset_seconds = (burst - min(burst, remaining)) / max(rpm / 60.0, 0.001)
                return RateLimitDecision(
                    allowed=allowed,
                    key=key,
                    remaining=max(0, int(remaining)),
                    burst=burst,
                    limit_per_minute=rpm,
                    retry_after_seconds=round(retry_after, 3) if not allowed else 0.0,
                    reset_at=datetime.now(timezone.utc) + timedelta(seconds=max(0.0, reset_seconds)),
                    backend="redis",
                )
            except Exception:  # noqa: BLE001 - degrade to in-memory buckets
                pass
        self.last_backend = "memory"
        return self._fallback.acquire(key, cost)

    async def reset(self, key: str | None = None) -> None:
        self._fallback.reset(key)

    async def aclose(self) -> None:
        close = getattr(self._redis, "aclose", None)
        if close is not None:
            try:
                await close()
            except Exception:  # noqa: BLE001
                pass


def build_rate_limiter(
    specs: dict[str, tuple[int, int]],
    redis_url: str | None = None,
) -> InMemoryRateLimiter | RedisTokenBucketLimiter:
    memory = InMemoryRateLimiter(specs)
    if not redis_url:
        return memory
    client = create_redis_client(redis_url)
    if client is None:
        return memory
    return RedisTokenBucketLimiter(client, specs, fallback=memory)


__all__ = [
    "InMemoryRateLimiter",
    "RATE_KEY_PREFIX",
    "RateLimitDecision",
    "RedisTokenBucketLimiter",
    "TokenBucket",
    "build_rate_limiter",
]
