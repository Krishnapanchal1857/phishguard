"""Resilience tests: caching, credential scoping, retries, rate limits, circuit breaker."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
import pytest
from providers_test_helpers import json_response

from intelligence.cache import InMemoryTTLCache
from intelligence.circuit_breaker import CircuitBreaker
from intelligence.errors import ProviderResponseError
from schemas.intelligence import utcnow

URL = "http://example.com/login"
VT_ENV = {"VIRUSTOTAL_ENABLED": "true", "VIRUSTOTAL_API_KEY": "vt-key-1"}


def vt_report(
    malicious: int = 0,
    suspicious: int = 0,
    harmless: int = 70,
    undetected: int = 0,
) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                },
                "last_analysis_date": 1_700_000_000,
            }
        }
    }


# ---------------------------------------------------------------------------
# Caching
# ---------------------------------------------------------------------------


async def test_successful_lookup_is_cached_with_verdict_ttl(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response(vt_report())

    registry = make_registry(env=VT_ENV, handler=handler)

    first = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "clean"
    assert first.cached is False
    assert first.expires_at is not None
    assert (first.expires_at - first.fetched_at).total_seconds() == 3600  # clean TTL
    assert request_log.count == 1

    # Equivalent URL in a different spelling hits the same normalized cache entry.
    second = await registry.lookup_one("virustotal", "url", "HXXP://Example[.]com:80/login#fragment")
    assert second.verdict == "clean"
    assert second.cached is True
    assert second.expires_at == first.expires_at
    assert second.fetched_at == first.fetched_at
    assert second.provider_key == "virustotal"
    assert request_log.count == 1  # no second HTTP call

    # A different indicator misses the cache.
    other = await registry.lookup_one("virustotal", "url", "http://example.com/other")
    assert other.cached is False
    assert request_log.count == 2


async def test_malicious_and_suspicious_ttls(make_registry, request_log) -> None:
    stats = {
        "http://example.com/malicious": vt_report(malicious=10, harmless=60),
        "http://example.com/suspicious": vt_report(suspicious=4, harmless=66),
        "http://example.com/unknown": vt_report(harmless=0, undetected=0),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        identifier = request.url.path.rsplit("/", 1)[-1]
        import base64

        raw = identifier + "=" * (-len(identifier) % 4)
        url = base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8")
        return json_response(stats[url])

    registry = make_registry(env=VT_ENV, handler=handler)

    malicious = await registry.lookup_one("virustotal", "url", "http://example.com/malicious")
    assert malicious.verdict == "malicious"
    assert (malicious.expires_at - malicious.fetched_at).total_seconds() == 86_400

    suspicious = await registry.lookup_one("virustotal", "url", "http://example.com/suspicious")
    assert suspicious.verdict == "suspicious"
    assert (suspicious.expires_at - suspicious.fetched_at).total_seconds() == 21_600

    unknown = await registry.lookup_one("virustotal", "url", "http://example.com/unknown")
    assert unknown.verdict == "unknown"
    assert (unknown.expires_at - unknown.fetched_at).total_seconds() == 900

    cached = await registry.lookup_one("virustotal", "url", "http://example.com/malicious")
    assert cached.cached is True and cached.verdict == "malicious"
    assert request_log.count == 3


async def test_cache_is_scoped_by_provider_credentials(make_registry) -> None:
    shared_cache = InMemoryTTLCache()
    seen_keys: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_keys.append(request.headers["x-apikey"])
        return json_response(vt_report())

    registry_a = make_registry(env=VT_ENV, handler=handler, cache=shared_cache)
    registry_b = make_registry(
        env={"VIRUSTOTAL_ENABLED": "true", "VIRUSTOTAL_API_KEY": "vt-key-2"},
        handler=handler,
        cache=shared_cache,
    )

    first = await registry_a.lookup_one("virustotal", "url", URL)
    assert first.cached is False and seen_keys == ["vt-key-1"]

    again = await registry_a.lookup_one("virustotal", "url", URL)
    assert again.cached is True and seen_keys == ["vt-key-1"]

    # Same URL, different API key/account scope -> must not reuse the other scope's cache entry.
    other_scope = await registry_b.lookup_one("virustotal", "url", URL)
    assert other_scope.cached is False
    assert seen_keys == ["vt-key-1", "vt-key-2"]

    cached_b = await registry_b.lookup_one("virustotal", "url", URL)
    assert cached_b.cached is True and seen_keys == ["vt-key-1", "vt-key-2"]

    # A fresh registry instance with the original key still benefits from the shared cache.
    registry_a_again = make_registry(env=VT_ENV, handler=handler, cache=shared_cache)
    reused = await registry_a_again.lookup_one("virustotal", "url", URL)
    assert reused.cached is True and seen_keys == ["vt-key-1", "vt-key-2"]


async def test_cache_ttl_is_bounded_by_provider_expiry(make_registry, request_log) -> None:
    expire_time = (utcnow() + timedelta(hours=2)).replace(microsecond=0)

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response(
            {"threat": {"threatTypes": ["MALWARE"], "expireTime": expire_time.isoformat().replace("+00:00", "Z")}}
        )

    registry = make_registry(
        env={"GOOGLE_WEB_RISK_ENABLED": "true", "GOOGLE_WEB_RISK_API_KEY": "gwr-key"},
        handler=handler,
    )
    first = await registry.lookup_one("google_web_risk", "url", URL)
    assert first.verdict == "malicious"
    assert first.expires_at == expire_time
    second = await registry.lookup_one("google_web_risk", "url", URL)
    assert second.cached is True
    assert second.expires_at == expire_time
    assert request_log.count == 1


async def test_cache_disabled_flag_forces_fresh_lookups(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response(vt_report())

    registry = make_registry(env={**VT_ENV, "TI_CACHE_ENABLED": "false"}, handler=handler)
    first = await registry.lookup_one("virustotal", "url", URL)
    second = await registry.lookup_one("virustotal", "url", URL)
    assert first.cached is False and second.cached is False
    assert request_log.count == 2


async def test_errors_and_rate_limits_are_never_cached_or_cleaned(make_registry, request_log) -> None:
    mode = {"status": 500}

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        if mode["status"] == 429:
            return json_response({"error": "slow down"}, status_code=429, headers={"Retry-After": "45"})
        if mode["status"] == 200:
            return json_response(vt_report())
        return json_response({"error": {"code": "InternalError"}}, status_code=500)

    registry = make_registry(env={**VT_ENV, "TI_MAX_RETRIES": "0"}, handler=handler)

    first = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "error"
    assert first.error_code == "upstream_5xx"
    assert first.score is None and first.cached is False

    second = await registry.lookup_one("virustotal", "url", URL)
    assert second.verdict == "error" and second.cached is False
    assert request_log.count == 2  # nothing was cached from the failures

    mode["status"] = 429
    limited = await registry.lookup_one("virustotal", "url", URL)
    assert limited.verdict == "rate_limited"
    assert limited.error_code == "rate_limited"
    assert limited.score is None
    assert limited.details["scope"] == "provider_http_429"
    assert limited.details["http_status"] == 429
    assert limited.details["retry_after_seconds"] == 45.0
    assert limited.rate_limit is not None
    assert limited.rate_limit["retry_after_seconds"] == 45.0
    assert request_log.count == 3  # Retry-After (45s) exceeds the backoff cap -> no immediate retry

    # Provider recovers: the next lookup performs a real call and succeeds.
    mode["status"] = 200
    recovered = await registry.lookup_one("virustotal", "url", URL)
    assert recovered.verdict == "clean" and recovered.cached is False
    assert request_log.count == 4


# ---------------------------------------------------------------------------
# Retries
# ---------------------------------------------------------------------------


async def test_5xx_is_retried_with_capped_backoff_then_succeeds(
    make_registry, request_log, sleep_recorder, monkeypatch
) -> None:
    monkeypatch.setattr("intelligence.registry.random.uniform", lambda low, high: 0.0)
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        attempts["n"] += 1
        if attempts["n"] <= 2:
            return json_response({"error": "unavailable"}, status_code=503)
        return json_response(vt_report(malicious=12, harmless=50))

    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "2", "TI_RETRY_BACKOFF_BASE_SECONDS": "0.01"},
        handler=handler,
    )
    result = await registry.lookup_one("virustotal", "url", URL)

    assert result.verdict == "malicious"
    assert result.cached is False
    assert request_log.count == 3
    assert sleep_recorder.calls == pytest.approx([0.01, 0.02])


async def test_retries_are_capped_and_exhaustion_is_a_typed_error(
    make_registry, request_log, sleep_recorder, monkeypatch
) -> None:
    monkeypatch.setattr("intelligence.registry.random.uniform", lambda low, high: 0.0)

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response({"error": "bad gateway"}, status_code=502)

    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "2", "TI_RETRY_BACKOFF_BASE_SECONDS": "0.01"},
        handler=handler,
    )
    result = await registry.lookup_one("virustotal", "url", URL)

    assert result.verdict == "error"
    assert result.error_code == "upstream_5xx"
    assert result.score is None
    assert result.details == {"retryable": True, "attempts": 3, "http_status": 502}
    assert request_log.count == 3  # 1 initial attempt + 2 retries, never more
    assert sleep_recorder.calls == pytest.approx([0.01, 0.02])


async def test_timeouts_and_network_errors_are_retried_and_mapped(
    make_registry, request_log, sleep_recorder
) -> None:
    import base64 as _b64
    timeout_id = _b64.urlsafe_b64encode(b"http://example.com/timeout").decode().rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        if timeout_id in str(request.url):
            raise httpx.ReadTimeout("timed out", request=request)
        raise httpx.ConnectError("connection refused", request=request)

    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "1", "TI_RETRY_BACKOFF_BASE_SECONDS": "0"},
        handler=handler,
    )

    timed_out = await registry.lookup_one("virustotal", "url", "http://example.com/timeout")
    assert timed_out.verdict == "error"
    assert timed_out.error_code == "timeout"
    assert timed_out.details["attempts"] == 2
    assert timed_out.details["retryable"] is True
    assert timed_out.score is None

    network = await registry.lookup_one("virustotal", "url", "http://example.com/network")
    assert network.verdict == "error"
    assert network.error_code == "network_error"
    assert network.details["attempts"] == 2

    assert request_log.count == 4
    # Backoff base is 0 in this test, so the registry does not sleep between attempts.
    assert sleep_recorder.calls == []
    # Both failures count against the circuit breaker.
    assert registry.status("virustotal").circuit_state == "closed"
    snapshot = registry._breaker.snapshot()["virustotal"]
    assert snapshot["consecutive_failures"] == 2
    assert snapshot["total_failures"] == 2


async def test_429_with_small_retry_after_is_retried_once(make_registry, request_log, sleep_recorder) -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        calls["n"] += 1
        if calls["n"] == 1:
            return json_response({"error": "rate limited"}, status_code=429, headers={"Retry-After": "0.5"})
        return json_response(vt_report())

    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "2", "TI_RETRY_BACKOFF_BASE_SECONDS": "0.01"},
        handler=handler,
    )
    result = await registry.lookup_one("virustotal", "url", URL)

    assert result.verdict == "clean"
    assert request_log.count == 2
    assert sleep_recorder.calls == [0.5]  # honours Retry-After instead of exponential backoff
    # A 429 is not an outage: it must not count as a circuit-breaker failure.
    assert registry._breaker.consecutive_failures("virustotal") == 0


async def test_auth_and_bad_request_errors_are_not_retried_and_do_not_trip_breaker(
    make_registry, request_log, sleep_recorder
) -> None:
    mode = {"status": 401}

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response({"error": "nope"}, status_code=mode["status"])

    registry = make_registry(
        env={
            **VT_ENV,
            "TI_MAX_RETRIES": "2",
            "TI_RETRY_BACKOFF_BASE_SECONDS": "0.01",
            "TI_CIRCUIT_FAILURE_THRESHOLD": "2",
        },
        handler=handler,
    )

    for _ in range(3):
        unauthorized = await registry.lookup_one("virustotal", "url", URL)
        assert unauthorized.verdict == "error"
        assert unauthorized.error_code == "unauthorized"
        assert unauthorized.details["attempts"] == 1
        assert unauthorized.details["http_status"] == 401
        assert unauthorized.details["retryable"] is False

    mode["status"] = 400
    bad_request = await registry.lookup_one("virustotal", "url", URL)
    assert bad_request.verdict == "error"
    assert bad_request.error_code == "invalid_indicator"
    assert bad_request.details["attempts"] == 1

    assert request_log.count == 4  # never retried
    assert sleep_recorder.calls == []
    assert registry.status("virustotal").circuit_state == "closed"
    assert registry._breaker.consecutive_failures("virustotal") == 0


async def test_invalid_response_body_is_typed_error_and_counts_as_failure(
    make_registry, request_log
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return httpx.Response(200, text="<html>not json</html>", headers={"content-type": "text/html"})

    registry = make_registry(env={**VT_ENV, "TI_MAX_RETRIES": "2"}, handler=handler)
    result = await registry.lookup_one("virustotal", "url", URL)
    assert result.verdict == "error"
    assert result.error_code == "invalid_response"
    assert result.details["attempts"] == 1  # invalid responses are not retried
    assert result.score is None
    assert registry._breaker.consecutive_failures("virustotal") == 1
    assert request_log.count == 1


# ---------------------------------------------------------------------------
# Local rate limiting
# ---------------------------------------------------------------------------


async def test_local_rate_limit_blocks_adapter_call_and_never_returns_clean(
    make_registry, request_log
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response(vt_report())

    registry = make_registry(
        env={
            **VT_ENV,
            "TI_VIRUSTOTAL_RPM": "1",
            "TI_VIRUSTOTAL_BURST": "1",
            "TI_CACHE_ENABLED": "false",
        },
        handler=handler,
    )

    first = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "clean"
    assert request_log.count == 1

    second = await registry.lookup_one("virustotal", "url", URL)
    assert second.verdict == "rate_limited"
    assert second.error_code == "rate_limited"
    assert second.score is None
    assert second.cached is False
    assert second.details["scope"] == "local_token_bucket"
    assert second.details["limit_per_minute"] == 1
    assert second.details["retry_after_seconds"] > 0
    assert second.rate_limit is not None
    assert second.rate_limit["remaining"] == 0
    assert second.rate_limit["retry_after_seconds"] > 0
    assert request_log.count == 1  # adapter was never called for the throttled lookup

    status = registry.rate_limit_status()
    assert isinstance(status, dict)


async def test_cache_hits_do_not_consume_rate_limit_tokens(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response(vt_report())

    registry = make_registry(
        env={**VT_ENV, "TI_VIRUSTOTAL_RPM": "1", "TI_VIRUSTOTAL_BURST": "1"},
        handler=handler,
    )

    first = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "clean" and first.cached is False

    cached = await registry.lookup_one("virustotal", "url", URL)
    assert cached.verdict == "clean" and cached.cached is True

    throttled = await registry.lookup_one("virustotal", "url", "http://example.com/other")
    assert throttled.verdict == "rate_limited"
    assert request_log.count == 1


# ---------------------------------------------------------------------------
# Circuit breaker
# ---------------------------------------------------------------------------


async def test_circuit_opens_after_consecutive_failures_and_short_circuits(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response({"error": "down"}, status_code=503)

    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "0", "TI_CIRCUIT_FAILURE_THRESHOLD": "2"},
        handler=handler,
    )

    first = await registry.lookup_one("virustotal", "url", URL)
    second = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "error" and first.error_code == "upstream_5xx"
    assert second.verdict == "error" and second.error_code == "upstream_5xx"
    assert request_log.count == 2
    assert registry.status("virustotal").circuit_state == "open"

    third = await registry.lookup_one("virustotal", "url", URL)
    assert third.verdict == "error"
    assert third.error_code == "circuit_open"
    assert third.score is None
    assert third.cached is False
    assert third.details["circuit_state"] == "open"
    assert third.details["retry_after_seconds"] > 0
    assert third.summary.startswith("Circuit breaker open")
    assert request_log.count == 2  # adapter was not called while the circuit is open

    # Other providers are unaffected by this provider's open circuit.
    assert registry.status("urlhaus").circuit_state == "closed"


async def test_half_open_probe_closes_circuit_and_failure_reopens_it(make_registry) -> None:
    now = {"t": 0.0}
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=30, clock=lambda: now["t"])
    mode = {"fail": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if mode["fail"]:
            return json_response({"error": "down"}, status_code=503)
        return json_response(vt_report(malicious=20, harmless=50))

    from intelligence.rate_limit import InMemoryRateLimiter
    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "0", "TI_CACHE_ENABLED": "false"},
        handler=handler,
        circuit_breaker=breaker,
        rate_limiter=InMemoryRateLimiter({"virustotal": (1000, 1000)}),
    )

    # Two consecutive failures open the circuit at t=0.
    for _ in range(2):
        failed = await registry.lookup_one("virustotal", "url", URL)
        assert failed.verdict == "error" and failed.error_code == "upstream_5xx"
    assert breaker.state("virustotal") == "open"

    blocked = await registry.lookup_one("virustotal", "url", URL)
    assert blocked.error_code == "circuit_open"
    assert blocked.details["retry_after_seconds"] == pytest.approx(30.0)

    now["t"] = 10.0
    still_blocked = await registry.lookup_one("virustotal", "url", URL)
    assert still_blocked.error_code == "circuit_open"
    assert still_blocked.details["retry_after_seconds"] == pytest.approx(20.0)

    # Cooldown elapsed: one probe is allowed; a success closes the circuit again.
    now["t"] = 31.0
    mode["fail"] = False
    recovered = await registry.lookup_one("virustotal", "url", URL)
    assert recovered.verdict == "malicious"
    assert breaker.state("virustotal") == "closed"
    assert breaker.consecutive_failures("virustotal") == 0

    # Failures after recovery need `failure_threshold` consecutive hits again.
    now["t"] = 32.0
    mode["fail"] = True
    first = await registry.lookup_one("virustotal", "url", URL)
    assert first.verdict == "error"
    assert breaker.state("virustotal") == "closed"
    second = await registry.lookup_one("virustotal", "url", URL)
    assert second.verdict == "error"
    assert breaker.state("virustotal") == "open"

    now["t"] = 40.0
    reopened = await registry.lookup_one("virustotal", "url", URL)
    assert reopened.error_code == "circuit_open"

    now["t"] = 63.0  # 33 + 30 -> cooldown again elapsed since the re-open at t=33
    mode["fail"] = False
    probe = await registry.lookup_one("virustotal", "url", URL)
    assert probe.verdict == "malicious"
    assert breaker.state("virustotal") == "closed"


async def test_non_outage_results_do_not_count_toward_breaker(make_registry) -> None:
    import base64
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=30)
    auth_id = base64.urlsafe_b64encode(b"http://example.com/auth-fail").decode().rstrip("=")

    def handler(request: httpx.Request) -> httpx.Response:
        if auth_id in str(request.url):
            return json_response({"error": "denied"}, status_code=403)
        return json_response(vt_report())

    from intelligence.rate_limit import InMemoryRateLimiter
    registry = make_registry(
        env={**VT_ENV, "TI_MAX_RETRIES": "0", "TI_CACHE_ENABLED": "false"},
        handler=handler,
        circuit_breaker=breaker,
        rate_limiter=InMemoryRateLimiter({"virustotal": (1000, 1000)}),
    )
    for _ in range(3):
        result = await registry.lookup_one("virustotal", "url", "http://example.com/auth-fail")
        assert result.verdict == "error" and result.error_code == "unauthorized"
        clean = await registry.lookup_one("virustotal", "url", "http://example.com/ok")
        assert clean.verdict == "clean"
    assert breaker.state("virustotal") == "closed"
    assert breaker.consecutive_failures("virustotal") == 0


async def test_unexpected_adapter_exception_becomes_internal_error(make_registry) -> None:
    registry = make_registry(env={"URLHAUS_ENABLED": "true"}, handler=lambda request: json_response({}))
    provider = registry.get_provider("urlhaus")

    async def explode(indicator, ctx, settings):
        raise RuntimeError("adapter bug with secret detail")

    provider._lookup = explode  # type: ignore[method-assign]
    result = await registry.lookup_one("urlhaus", "url", URL)

    assert result.verdict == "error"
    assert result.error_code == "internal_error"
    assert result.score is None
    assert result.details["error_type"] == "RuntimeError"
    assert "secret detail" not in result.model_dump_json()
    assert registry._breaker.consecutive_failures("urlhaus") == 1


async def test_adapter_returning_wrong_type_or_errors_are_canonicalized(make_registry) -> None:
    registry = make_registry(env={"URLHAUS_ENABLED": "true"}, handler=lambda request: json_response({}))
    provider = registry.get_provider("urlhaus")

    async def wrong_type(indicator, ctx, settings):
        return {"verdict": "clean"}

    provider._lookup = wrong_type  # type: ignore[method-assign]
    result = await registry.lookup_one("urlhaus", "url", URL)
    assert result.verdict == "error"
    assert result.error_code == "invalid_response"

    async def raises_provider_error(indicator, ctx, settings):
        raise ProviderResponseError("bad shape")

    provider._lookup = raises_provider_error  # type: ignore[method-assign]
    result = await registry.lookup_one("urlhaus", "url", "http://example.com/other")
    assert result.verdict == "error"
    assert result.error_code == "invalid_response"

    # Provider identity is canonicalized even if an adapter tries to claim another provider.
    async def spoofed(indicator, ctx, settings):
        return provider.build_result(indicator, "malicious", "spoof", score=250.0, details={}).model_copy(
            update={"provider_key": "virustotal", "provider_version": "9.9.9", "cached": True}
        )

    provider._lookup = spoofed  # type: ignore[method-assign]
    result = await registry.lookup_one("urlhaus", "url", "http://example.com/spoof")
    assert result.provider_key == "urlhaus"
    assert result.provider_version == "1.0.0"
    assert result.cached is False
    assert result.score == 100.0  # clamped


async def test_secrets_never_leak_through_errors(make_registry) -> None:
    secret = "super-secret-gwr-api-key-123"

    def handler(request: httpx.Request) -> httpx.Response:
        # The key legitimately travels in the query string of the upstream request...
        assert request.url.params["key"] == secret
        return json_response({"error": "boom"}, status_code=500)

    registry = make_registry(
        env={
            "GOOGLE_WEB_RISK_ENABLED": "true",
            "GOOGLE_WEB_RISK_API_KEY": secret,
            "TI_MAX_RETRIES": "0",
        },
        handler=handler,
    )
    result = await registry.lookup_one("google_web_risk", "url", URL)
    assert result.verdict == "error"
    assert result.error_code == "upstream_5xx"
    dumped = result.model_dump_json()
    assert secret not in dumped
    assert "key=" not in dumped
