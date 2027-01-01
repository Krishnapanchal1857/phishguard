"""Shared async HTTP wrapper for provider adapters.

Uses one pooled ``httpx.AsyncClient`` per registry with ``trust_env=False`` (no ambient
proxy/cert environment surprises) and redirects disabled (provider APIs must not
redirect credentials). Network errors and timeouts become typed provider exceptions.
"""

from __future__ import annotations

from typing import Any

import httpx

from .errors import ProviderNetworkError, ProviderTimeoutError

USER_AGENT = "PhishGuard-AI-ThreatIntel/1.0"


class HttpClient:
    """Thin injectable wrapper around ``httpx.AsyncClient``."""

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        default_timeout: float = 8.0,
        user_agent: str = USER_AGENT,
    ) -> None:
        self._client = client
        self._transport = transport
        self._default_timeout = float(default_timeout)
        self._user_agent = user_agent
        self._owns_client = client is None
        self._closed = False

    @property
    def default_timeout(self) -> float:
        return self._default_timeout

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or (self._owns_client and self._client.is_closed):
            kwargs: dict[str, Any] = {
                "timeout": httpx.Timeout(self._default_timeout),
                "follow_redirects": False,
                "trust_env": False,
                "headers": {"User-Agent": self._user_agent, "Accept": "application/json"},
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: Any = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        client = self._ensure_client()
        effective_timeout = self._default_timeout if timeout is None else max(0.1, float(timeout))
        try:
            return await client.request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
                json=json,
                timeout=effective_timeout,
            )
        except httpx.TimeoutException as exc:
            raise ProviderTimeoutError(f"request to {_safe_host(url)} timed out") from exc
        except httpx.HTTPError as exc:
            raise ProviderNetworkError(f"request to {_safe_host(url)} failed: {type(exc).__name__}") from exc

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def aclose(self) -> None:
        self._closed = True
        if self._client is not None and self._owns_client and not self._client.is_closed:
            await self._client.aclose()


def _safe_host(url: str) -> str:
    """Host only; never echo query strings (they can carry API keys)."""
    try:
        parsed = httpx.URL(url)
        return f"{parsed.scheme}://{parsed.host}" if parsed.host else "<provider>"
    except Exception:  # pragma: no cover - defensive
        return "<provider>"


__all__ = ["HttpClient", "USER_AGENT"]
