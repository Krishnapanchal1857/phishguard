"""Provider registry: configuration gate, cache, rate limit, circuit breaker, retries.

Per-lookup path (docs/02 §9): configuration gate -> cache -> local token bucket ->
circuit breaker -> adapter -> normalized/validated ProviderResult. ``not_configured``,
``error`` and ``rate_limited`` are never converted to ``clean`` and are never cached.
"""

from __future__ import annotations

import asyncio
import inspect
import random
import threading
from datetime import timedelta
from typing import Any, Awaitable, Callable

import httpx

from schemas.intelligence import (
    CACHEABLE_VERDICTS,
    NormalizedIndicator,
    ProviderResult,
    ProviderStatus,
    canonical_indicator_type,
    normalize_indicator,
    utcnow,
)
from .base import ProviderContext, ThreatIntelProvider, clamp_score
from .cache import CacheBackend, build_cache, make_cache_key, ttl_for_result
from .circuit_breaker import CircuitBreaker
from .config import Settings, load_settings
from .errors import (
    ProviderError,
    ProviderRateLimitError,
    ProviderResponseError,
)
from .http import HttpClient
from .providers import PROVIDER_CLASSES, PROVIDER_ORDER
from .providers.dns import DNSProvider
from .rate_limit import InMemoryRateLimiter, RateLimitDecision, build_rate_limiter

#: Error codes that mean the provider is reachable but the request/credentials are wrong.
_NON_OUTAGE_ERROR_CODES = frozenset(
    {
        "unauthorized",
        "auth_error",
        "invalid_indicator",
        "not_found",
        "dependency_missing",
        "unsupported_indicator_type",
        "invalid_configuration",
        "http_error",
    }
)


class ProviderRegistry:
    """Holds one adapter instance per provider plus shared cache/limit/breaker state."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        http_client: HttpClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        cache: CacheBackend | None = None,
        rate_limiter: Any | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        resolver_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._explicit_settings = settings
        cfg = settings if settings is not None else load_settings()
        self._initial_settings = cfg
        self._http = http_client or HttpClient(transport=transport, default_timeout=cfg.timeout_seconds)
        self._cache: CacheBackend = cache if cache is not None else build_cache(cfg.redis_url)
        self._rate_limiter: Any = (
            rate_limiter if rate_limiter is not None else build_rate_limiter(cfg.rate_limits, cfg.redis_url)
        )
        self._breaker = circuit_breaker or CircuitBreaker(
            failure_threshold=cfg.failure_threshold,
            cooldown_seconds=cfg.cooldown_seconds,
        )
        self._sleep = sleep or asyncio.sleep
        self._applied_specs = dict(cfg.rate_limits)
        self._providers: dict[str, ThreatIntelProvider] = {}
        for key in PROVIDER_ORDER:
            cls = PROVIDER_CLASSES[key]
            if cls is DNSProvider:
                self._providers[key] = cls(self._http, settings=cfg, cache=self._cache, resolver_factory=resolver_factory)
            else:
                self._providers[key] = cls(self._http, settings=cfg, cache=self._cache)

    # -- settings ------------------------------------------------------------
    def _current_settings(self) -> Settings:
        if self._explicit_settings is not None:
            return self._explicit_settings
        return load_settings()

    def refresh(self) -> None:
        """Re-read configuration on next call (no-op for explicitly injected settings)."""
        if self._explicit_settings is None:
            self._initial_settings = load_settings()

    # -- introspection -------------------------------------------------------
    def keys(self) -> tuple[str, ...]:
        return tuple(PROVIDER_ORDER)

    def get_provider(self, provider_key: str) -> ThreatIntelProvider:
        provider = self._providers.get(provider_key)
        if provider is None:
            raise KeyError(f"unknown provider: {provider_key}")
        return provider

    def status(self, provider_key: str) -> ProviderStatus:
        provider = self.get_provider(provider_key)
        cfg = self._current_settings()
        enabled = provider.is_enabled(cfg)
        missing = provider.missing_credentials(cfg)
        configured = enabled and not missing
        if configured:
            status_value = "configured"
        elif not enabled:
            status_value = "disabled"
        else:
            status_value = "not_configured"
        return ProviderStatus(
            key=provider.key,
            display_name=provider.display_name,
            provider_version=provider.provider_version,
            enabled=enabled,
            configured=configured,
            status=status_value,  # type: ignore[arg-type]
            supported_types=list(provider.supported_types),  # type: ignore[arg-type]
            requires_credentials=provider.requires_credentials,
            license_status=provider.license_status,
            license_notes=provider.license_notes,
            reliability_hint=provider.reliability_hint,
            missing_credentials=missing,
            docs_url=provider.docs_url,
            circuit_state=self._breaker.state(provider.key),
            notes=provider.notes,
        )

    def list_providers(self) -> list[dict[str, Any]]:
        return [self.status(key).model_dump() for key in PROVIDER_ORDER]

    def rate_limit_status(self) -> dict[str, Any]:
        snapshot = getattr(self._rate_limiter, "snapshot", None)
        if callable(snapshot):
            return snapshot()
        return {"backend": getattr(self._rate_limiter, "last_backend", type(self._rate_limiter).__name__)}

    # -- lookup --------------------------------------------------------------
    async def lookup(
        self,
        indicator_type: str,
        value: str,
        provider_keys: list[str] | tuple[str, ...] | None = None,
    ) -> list[ProviderResult]:
        """Look up one indicator across selected (or all supporting) providers.

        Raises ``ValueError`` for an invalid indicator and ``KeyError`` for an unknown
        provider key. Provider failures never raise: they become typed ``ProviderResult``s.
        """
        canonical = canonical_indicator_type(indicator_type)
        indicator = normalize_indicator(canonical, value)
        cfg = self._current_settings()
        if provider_keys is not None:
            if isinstance(provider_keys, str):
                keys = [provider_keys]
            else:
                keys = list(dict.fromkeys(provider_keys))
            unknown = [key for key in keys if key not in self._providers]
            if unknown:
                raise KeyError(f"unknown provider(s): {', '.join(unknown)}")
        else:
            keys = [key for key in PROVIDER_ORDER if canonical in self._providers[key].supported_types]
        if not keys:
            return []
        return list(
            await asyncio.gather(
                *(self._lookup_provider(self._providers[key], indicator, cfg) for key in keys)
            )
        )

    async def lookup_one(
        self,
        provider_key: str,
        indicator_type: str,
        value: str,
    ) -> ProviderResult:
        results = await self.lookup(indicator_type, value, provider_keys=[provider_key])
        return results[0]

    async def _lookup_provider(
        self,
        provider: ThreatIntelProvider,
        indicator: NormalizedIndicator,
        cfg: Settings,
    ) -> ProviderResult:
        # Disabled/unconfigured providers always report not_configured (never clean, never
        # a network call), even when asked about an indicator type they do not support.
        if not provider.is_configured(cfg):
            return provider.not_configured_result(indicator, cfg)
        if indicator.indicator_type not in provider.supported_types:
            return provider.unsupported_result(indicator)

        # 1. Cache (successful verdicts only; scoped by provider + credential fingerprint).
        cache_key: str | None = None
        if cfg.cache_enabled:
            cache_key = make_cache_key(
                provider.key,
                provider.credential_scope(cfg),
                indicator.indicator_type,
                indicator.normalized,
            )
            cached = await self._cache_get(cache_key)
            if cached is not None:
                try:
                    cached_result = ProviderResult.model_validate_json(cached)
                    if cached_result.expires_at is None or cached_result.expires_at > utcnow():
                        return cached_result.model_copy(update={"cached": True})
                except Exception:  # noqa: BLE001 - corrupt cache entry is ignored
                    pass
                await self._cache_delete(cache_key)

        # 2. Local token bucket (shared Redis bucket when configured).
        decision = await self._acquire_rate(provider.key, cfg)
        rate_limit_dict = decision.as_rate_limit_dict()
        if not decision.allowed:
            return provider.build_result(
                indicator,
                "rate_limited",
                (
                    f"Local rate limit exceeded for {provider.display_name}; "
                    f"retry in {decision.retry_after_seconds:.1f}s."
                ),
                error_code="rate_limited",
                details={
                    "scope": "local_token_bucket",
                    "retry_after_seconds": decision.retry_after_seconds,
                    "limit_per_minute": decision.limit_per_minute,
                },
                rate_limit=rate_limit_dict,
            )

        # 3. Circuit breaker.
        breaker_decision = self._breaker.allow(provider.key)
        if not breaker_decision.allowed:
            return provider.build_result(
                indicator,
                "error",
                (
                    f"Circuit breaker open for {provider.display_name}; "
                    f"retry in {breaker_decision.retry_after_seconds:.1f}s."
                ),
                error_code="circuit_open",
                details={
                    "circuit_state": breaker_decision.state,
                    "retry_after_seconds": breaker_decision.retry_after_seconds,
                },
                rate_limit=rate_limit_dict,
            )

        # 4. Adapter call with bounded retries for idempotent lookups.
        max_attempts = 1 + max(0, int(cfg.max_retries))
        ctx = ProviderContext(timeout_seconds=cfg.timeout_seconds)
        for attempt in range(max_attempts):
            try:
                raw_result = await provider._lookup(indicator, ctx, cfg)
                if not isinstance(raw_result, ProviderResult):
                    raise ProviderResponseError("adapter did not return a ProviderResult")
                result = self._canonicalize_result(provider, indicator, raw_result, rate_limit_dict)

                if result.verdict == "not_configured":
                    self._breaker.record_success(provider.key)
                    return result
                if result.verdict == "rate_limited":
                    self._breaker.record_success(provider.key)
                    return result
                if result.verdict == "error":
                    if result.error_code in _NON_OUTAGE_ERROR_CODES:
                        self._breaker.record_success(provider.key)
                    else:
                        self._breaker.record_failure(provider.key)
                    return result

                # Success verdict (malicious/suspicious/clean/unknown).
                self._breaker.record_success(provider.key)
                ttl = ttl_for_result(result, cfg.cache_ttl) if cfg.cache_enabled else 0
                expires_at = result.expires_at
                if expires_at is None and ttl > 0:
                    expires_at = result.fetched_at + timedelta(seconds=ttl)
                result = result.model_copy(update={"expires_at": expires_at, "cached": False})
                if cache_key is not None and ttl > 0 and result.verdict in CACHEABLE_VERDICTS:
                    await self._cache_set(cache_key, result.model_dump_json(), ttl)
                return result

            except ProviderError as exc:
                if exc.retryable and attempt < max_attempts - 1:
                    delay = self._retry_delay(attempt, cfg, exc)
                    if delay is not None:
                        if delay > 0:
                            await self._sleep(delay)
                        continue
                if isinstance(exc, ProviderRateLimitError):
                    self._breaker.record_success(provider.key)
                    rl = dict(rate_limit_dict)
                    if exc.retry_after is not None:
                        rl["retry_after_seconds"] = exc.retry_after
                        rl["reset_at"] = (utcnow() + timedelta(seconds=exc.retry_after)).isoformat()
                    summary = f"{provider.display_name} rate limited the request"
                    summary += f"; retry after {exc.retry_after:.0f}s." if exc.retry_after else "."
                    return provider.build_result(
                        indicator,
                        "rate_limited",
                        summary,
                        error_code="rate_limited",
                        details={
                            "scope": "provider_http_429",
                            "http_status": 429,
                            "retry_after_seconds": exc.retry_after,
                            "attempts": attempt + 1,
                        },
                        rate_limit=rl,
                    )
                if exc.counts_as_failure:
                    self._breaker.record_failure(provider.key)
                else:
                    self._breaker.record_success(provider.key)
                return provider.build_result(
                    indicator,
                    "error",
                    f"{provider.display_name} lookup failed ({exc.code}).",
                    error_code=exc.code,
                    details={
                        "retryable": exc.retryable,
                        "attempts": attempt + 1,
                        "http_status": exc.status_code,
                    },
                    rate_limit=rate_limit_dict,
                )
            except Exception as exc:  # noqa: BLE001 - adapter bugs become typed errors
                self._breaker.record_failure(provider.key)
                return provider.build_result(
                    indicator,
                    "error",
                    f"{provider.display_name} lookup failed (internal_error).",
                    error_code="internal_error",
                    details={"error_type": type(exc).__name__, "attempts": attempt + 1},
                    rate_limit=rate_limit_dict,
                )

        # Unreachable loop exit; fail closed rather than returning clean.
        self._breaker.record_failure(provider.key)
        return provider.build_result(
            indicator,
            "error",
            f"{provider.display_name} lookup failed (retries exhausted).",
            error_code="retries_exhausted",
            details={"attempts": max_attempts},
            rate_limit=rate_limit_dict,
        )

    # -- internals -----------------------------------------------------------
    def _canonicalize_result(
        self,
        provider: ThreatIntelProvider,
        indicator: NormalizedIndicator,
        result: ProviderResult,
        rate_limit: dict[str, Any],
    ) -> ProviderResult:
        """Adapters may not impersonate another provider or indicator type."""
        updates: dict[str, Any] = {
            "provider_key": provider.key,
            "provider_version": provider.provider_version,
            "indicator_type": indicator.indicator_type,
            "cached": False,
        }
        if result.verdict not in ("malicious", "suspicious", "clean"):
            updates["score"] = None
        elif result.score is not None:
            updates["score"] = clamp_score(result.score)
        if result.rate_limit is None:
            updates["rate_limit"] = rate_limit
        if result.fetched_at is None:  # pragma: no cover - pydantic default supplies it
            updates["fetched_at"] = utcnow()
        return result.model_copy(update=updates)

    def _retry_delay(self, attempt: int, cfg: Settings, exc: ProviderError) -> float | None:
        if isinstance(exc, ProviderRateLimitError) and exc.retry_after is not None:
            # Respect Retry-After; if the provider asks for a long pause, surface it now.
            if exc.retry_after > cfg.retry_backoff_max:
                return None
            return max(0.0, exc.retry_after)
        base = cfg.retry_backoff_base
        if base <= 0:
            return 0.0
        delay = min(cfg.retry_backoff_max, base * (2**attempt))
        jitter = random.uniform(0.0, base * 0.25)
        return min(cfg.retry_backoff_max, delay + jitter)

    async def _acquire_rate(self, key: str, cfg: Settings) -> RateLimitDecision:
        if cfg.rate_limits != self._applied_specs:
            try:
                self._rate_limiter.configure(dict(cfg.rate_limits))
                self._applied_specs = dict(cfg.rate_limits)
            except Exception:  # noqa: BLE001
                pass
        outcome = self._rate_limiter.acquire(key)
        if inspect.isawaitable(outcome):
            outcome = await outcome
        return outcome

    async def _cache_get(self, key: str) -> str | None:
        try:
            return await self._cache.get(key)
        except Exception:  # noqa: BLE001 - cache outage must not break lookups
            return None

    async def _cache_set(self, key: str, value: str, ttl: int) -> None:
        try:
            await self._cache.set(key, value, ttl)
        except Exception:  # noqa: BLE001
            pass

    async def _cache_delete(self, key: str) -> None:
        try:
            await self._cache.delete(key)
        except Exception:  # noqa: BLE001
            pass

    async def aclose(self) -> None:
        for closer in (
            getattr(self._cache, "aclose", None),
            getattr(self._rate_limiter, "aclose", None),
            getattr(self._http, "aclose", None),
        ):
            if closer is not None:
                try:
                    await closer()
                except Exception:  # noqa: BLE001
                    pass


# ---------------------------------------------------------------------------
# Process-wide singleton + module-level convenience functions
# ---------------------------------------------------------------------------

_registry: ProviderRegistry | None = None
_registry_lock = threading.Lock()


def get_registry() -> ProviderRegistry:
    global _registry
    if _registry is None:
        with _registry_lock:
            if _registry is None:
                _registry = ProviderRegistry()
    return _registry


def reset_registry() -> None:
    """Drop the singleton (tests call this after changing environment flags)."""
    global _registry
    with _registry_lock:
        _registry = None


def list_providers() -> list[dict[str, Any]]:
    return get_registry().list_providers()


def status(provider_key: str) -> ProviderStatus:
    return get_registry().status(provider_key)


async def lookup(
    indicator_type: str,
    value: str,
    provider_keys: list[str] | tuple[str, ...] | None = None,
) -> list[ProviderResult]:
    return await get_registry().lookup(indicator_type, value, provider_keys=provider_keys)


__all__ = [
    "ProviderRegistry",
    "PROVIDER_ORDER",
    "get_registry",
    "list_providers",
    "lookup",
    "reset_registry",
    "status",
]
