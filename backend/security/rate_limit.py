"""Rate limiting helpers (in-memory default; optional Redis-backed fixed window)."""

from __future__ import annotations

import logging
import math
import time
from collections import deque
from dataclasses import dataclass

from api.config import get_settings

logger = logging.getLogger("phishguard.rate_limit")


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_after: int
    retry_after: int

    def headers(self) -> dict[str, str]:
        headers = {
            "RateLimit-Limit": str(self.limit),
            "RateLimit-Remaining": str(max(0, self.remaining)),
            "RateLimit-Reset": str(max(1, self.reset_after)),
        }
        if not self.allowed:
            headers["Retry-After"] = str(max(1, self.retry_after))
        return headers


class MemoryRateLimiter:
    """Sliding-window log limiter. Fine for a single local process and tests."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.monotonic()
        if len(self._hits) > 20_000:
            self._prune(now)
        window = max(1, int(window_seconds))
        limit = max(1, int(limit))
        bucket = self._hits.get(key)
        if bucket is None:
            bucket = deque()
            self._hits[key] = bucket
        cutoff = now - window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            retry = max(1, int(math.ceil(bucket[0] + window - now)))
            return RateLimitResult(False, limit, 0, retry, retry)
        bucket.append(now)
        remaining = limit - len(bucket)
        oldest = bucket[0]
        reset_after = max(1, int(math.ceil(oldest + window - now)))
        return RateLimitResult(True, limit, remaining, reset_after, 0)

    def _prune(self, now: float) -> None:
        stale = [key for key, dq in self._hits.items() if not dq or now - dq[-1] > 3600]
        for key in stale:
            self._hits.pop(key, None)

    def reset(self) -> None:
        self._hits.clear()

    def reset_key(self, key: str) -> None:
        self._hits.pop(key, None)


class RateLimiter:
    """Facade choosing Redis (optional) with transparent in-memory fallback."""

    def __init__(self, use_redis: bool = False, redis_url: str = "") -> None:
        self._memory = MemoryRateLimiter()
        self._use_redis = use_redis
        self._redis_url = redis_url
        self._redis = None
        self._redis_failed = False

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        if self._use_redis and not self._redis_failed:
            result = await self._hit_redis(key, limit, window_seconds)
            if result is not None:
                return result
        return await self._memory.hit(key, limit, window_seconds)

    async def _hit_redis(self, key: str, limit: int, window_seconds: int) -> RateLimitResult | None:
        try:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            if self._redis is None:
                self._redis = aioredis.from_url(
                    self._redis_url, socket_connect_timeout=1.0, socket_timeout=1.0
                )
            window = max(1, int(window_seconds))
            limit = max(1, int(limit))
            bucket = int(time.time() // window)
            redis_key = f"phishguard:rl:{key}:{bucket}"
            pipe = self._redis.pipeline()
            pipe.incr(redis_key)
            pipe.expire(redis_key, window + 1)
            values = await pipe.execute()
            count = int(values[0])
            ttl = await self._redis.ttl(redis_key)
            reset_after = max(1, int(ttl) if ttl and int(ttl) > 0 else window)
            if count > limit:
                return RateLimitResult(False, limit, 0, reset_after, reset_after)
            return RateLimitResult(True, limit, limit - count, reset_after, 0)
        except Exception as exc:  # pragma: no cover - requires Redis
            logger.warning("Redis rate limiter unavailable (%s); using in-memory limiter", type(exc).__name__)
            self._redis_failed = True
            return None

    def reset(self) -> None:
        self._memory.reset()

    def reset_key(self, key: str) -> None:
        self._memory.reset_key(key)


_limiter: RateLimiter | None = None


def get_rate_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        settings = get_settings()
        _limiter = RateLimiter(
            use_redis=bool(settings.rate_limit_use_redis), redis_url=settings.redis_url
        )
    return _limiter


def reset_rate_limiter() -> None:
    global _limiter
    if _limiter is not None:
        _limiter.reset()
    _limiter = None
