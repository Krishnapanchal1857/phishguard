"""Typed provider errors. The registry maps these to ProviderResult, never to clean."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


class ProviderError(Exception):
    """Base class for adapter/transport failures.

    Attributes:
        code: stable machine-readable error code placed on ``ProviderResult.error_code``.
        retryable: whether the registry may retry the (idempotent) lookup.
        counts_as_failure: whether the failure contributes to the circuit breaker.
        retry_after: provider-requested delay in seconds (``Retry-After``).
        status_code: optional HTTP status for diagnostics.
    """

    def __init__(
        self,
        code: str = "provider_error",
        message: str = "",
        *,
        retryable: bool = False,
        counts_as_failure: bool = False,
        retry_after: float | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.retryable = retryable
        self.counts_as_failure = counts_as_failure
        self.retry_after = retry_after
        self.status_code = status_code


class ProviderTimeoutError(ProviderError):
    def __init__(self, message: str = "provider request timed out") -> None:
        super().__init__("timeout", message, retryable=True, counts_as_failure=True)


class ProviderNetworkError(ProviderError):
    def __init__(self, message: str = "provider network error") -> None:
        super().__init__("network_error", message, retryable=True, counts_as_failure=True)


class ProviderServerError(ProviderError):
    def __init__(self, status_code: int, message: str = "") -> None:
        super().__init__(
            "upstream_5xx",
            message or f"provider returned HTTP {status_code}",
            retryable=True,
            counts_as_failure=True,
            status_code=status_code,
        )


class ProviderRateLimitError(ProviderError):
    def __init__(self, retry_after: float | None = None, message: str = "provider rate limited the request") -> None:
        super().__init__(
            "rate_limited",
            message,
            retryable=True,
            counts_as_failure=False,
            retry_after=retry_after,
            status_code=429,
        )


class ProviderAuthError(ProviderError):
    def __init__(self, status_code: int = 401, message: str = "provider rejected the credentials") -> None:
        super().__init__(
            "unauthorized" if status_code in (401, 403) else "auth_error",
            message,
            retryable=False,
            counts_as_failure=False,
            status_code=status_code,
        )


class ProviderBadRequestError(ProviderError):
    def __init__(self, message: str = "provider rejected the indicator", code: str = "invalid_indicator") -> None:
        super().__init__(code, message, retryable=False, counts_as_failure=False, status_code=400)


class ProviderNotFoundError(ProviderError):
    def __init__(self, message: str = "not found at provider") -> None:
        super().__init__("not_found", message, retryable=False, counts_as_failure=False, status_code=404)


class ProviderResponseError(ProviderError):
    def __init__(self, message: str = "provider returned an invalid response", code: str = "invalid_response") -> None:
        super().__init__(code, message, retryable=False, counts_as_failure=True)


class ProviderDependencyError(ProviderError):
    def __init__(self, message: str = "optional provider dependency is not installed") -> None:
        super().__init__("dependency_missing", message, retryable=False, counts_as_failure=False)


def parse_retry_after(value: str | None) -> float | None:
    """Parse ``Retry-After`` (delta seconds or HTTP-date) into a non-negative delay."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = float(text)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        retry_at = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())


def check_response(response) -> None:  # noqa: ANN001 - httpx.Response without importing httpx here
    """Raise a typed error for non-success provider HTTP statuses.

    Adapters call this after handling endpoint-specific statuses (e.g. 404 = no record).
    """
    status = int(response.status_code)
    if 200 <= status < 300:
        return
    if status == 429:
        raise ProviderRateLimitError(retry_after=parse_retry_after(response.headers.get("retry-after")))
    if status in (401, 403):
        raise ProviderAuthError(status)
    if status == 408:
        raise ProviderTimeoutError("provider reported request timeout (HTTP 408)")
    if status in (400, 422):
        raise ProviderBadRequestError(f"provider rejected the lookup (HTTP {status})")
    if status == 404:
        raise ProviderNotFoundError()
    if status >= 500:
        raise ProviderServerError(status)
    raise ProviderError("http_error", f"provider returned HTTP {status}", status_code=status)


__all__ = [
    "ProviderAuthError",
    "ProviderBadRequestError",
    "ProviderDependencyError",
    "ProviderError",
    "ProviderNetworkError",
    "ProviderNotFoundError",
    "ProviderRateLimitError",
    "ProviderResponseError",
    "ProviderServerError",
    "ProviderTimeoutError",
    "check_response",
    "parse_retry_after",
]
