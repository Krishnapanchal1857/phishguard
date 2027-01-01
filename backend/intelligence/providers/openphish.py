"""OpenPhish feed-membership adapter (URL and domain).

The feed is fetched at most once per TTL per process/cache and matched in memory.
Feed URL defaults to ``https://openphish.com/feed.txt`` and is configurable through
``OPENPHISH_FEED_URL`` (e.g. a licensed feed gateway). ``OPENPHISH_API_KEY`` is sent
as an ``Authorization: Bearer`` header when set.

Licensing: OpenPhish commercial feed licence/entitlement must be confirmed before
enabling; the public feed is delayed/limited and scraping the web UI is not allowed.
Results are feed-membership only (absence from the feed is weak evidence).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from schemas.intelligence import NormalizedIndicator, ProviderResult, normalize_url, utcnow
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderError, ProviderResponseError, check_response
from ._common import iso, parse_datetime

FEED_DEFAULT_URL = "https://openphish.com/feed.txt"


class OpenPhishProvider(ThreatIntelProvider):
    key = "openphish"
    display_name = "OpenPhish"
    provider_version = "1.0.0"
    supported_types = ("url", "domain")
    requires_credentials = False  # feed entitlement may be carried by URL or API key
    required_env: tuple[str, ...] = ()
    secret_env = ("OPENPHISH_API_KEY",)
    enabled_env = "OPENPHISH_ENABLED"
    license_status = "review_required"
    license_notes = (
        "OpenPhish commercial licence/feed entitlement must be confirmed before enabling; "
        "no unlicensed scraping. Public feed data is delayed and limited."
    )
    reliability_hint = 0.7
    docs_url = "https://openphish.com/"
    base_url = FEED_DEFAULT_URL

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._feed_memory: tuple[float, dict[str, Any]] | None = None
        self._feed_lock: asyncio.Lock | None = None

    def _feed_settings(self, settings: Settings) -> tuple[str, int, int, int]:
        feed_url = (settings.get("OPENPHISH_FEED_URL") or FEED_DEFAULT_URL).strip()
        ttl = settings.integer("OPENPHISH_FEED_TTL_SECONDS", 600, minimum=30, maximum=3600)
        max_bytes = settings.integer("OPENPHISH_FEED_MAX_BYTES", 2_000_000, minimum=100_000, maximum=10_000_000)
        max_lines = settings.integer("OPENPHISH_FEED_MAX_LINES", 50_000, minimum=100, maximum=200_000)
        return feed_url, ttl, max_bytes, max_lines

    async def _load_feed(self, settings: Settings, ctx: ProviderContext) -> dict[str, Any]:
        feed_url, ttl, max_bytes, max_lines = self._feed_settings(settings)
        if not feed_url.startswith(("http://", "https://")):
            raise ProviderError("invalid_configuration", "OPENPHISH_FEED_URL must be an http(s) URL")
        scope = self.credential_scope(settings)
        cache_key = "openphish:feed:" + hashlib.sha256(f"{feed_url}|{scope}".encode("utf-8")).hexdigest()[:24]
        now = time.monotonic()
        if self._feed_memory is not None:
            expires_mono, feed = self._feed_memory
            if expires_mono > now and feed.get("feed_url") == feed_url and feed.get("ttl") == ttl:
                return feed
        if self.cache is not None:
            try:
                cached = await self.cache.get(cache_key)
            except Exception:  # noqa: BLE001
                cached = None
            if cached:
                try:
                    data = json.loads(cached)
                    fetched = parse_datetime(data.get("feed_fetched_at")) or utcnow()
                    remaining = ttl - (utcnow() - fetched).total_seconds()
                    if remaining > 0 and isinstance(data.get("urls"), list) and isinstance(data.get("hosts"), list):
                        feed = {
                            "urls": set(data["urls"]),
                            "hosts": set(data["hosts"]),
                            "feed_size": int(data.get("feed_size", len(data["urls"]))),
                            "feed_fetched_at": fetched,
                            "feed_url": feed_url,
                            "ttl": ttl,
                        }
                        self._feed_memory = (now + remaining, feed)
                        return feed
                except Exception:  # noqa: BLE001
                    pass

        if self._feed_lock is None:
            self._feed_lock = asyncio.Lock()
        async with self._feed_lock:
            if self._feed_memory is not None:
                expires_mono, feed = self._feed_memory
                if expires_mono > time.monotonic() and feed.get("feed_url") == feed_url and feed.get("ttl") == ttl:
                    return feed
            headers = {"Accept": "text/plain"}
            api_key = settings.get("OPENPHISH_API_KEY")
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            response = await self.http.get(feed_url, headers=headers, timeout=ctx.timeout)
            check_response(response)
            raw = response.content or b""
            if len(raw) > max_bytes:
                raise ProviderResponseError("OpenPhish feed exceeded the configured size cap", code="feed_too_large")
            text = raw.decode("utf-8", errors="replace")
            stripped = text.lstrip()
            if stripped.startswith("<"):
                raise ProviderResponseError(
                    "OpenPhish feed returned markup instead of a URL list (possible entitlement or login page)",
                    code="invalid_feed",
                )
            urls: set[str] = set()
            hosts: set[str] = set()
            for line in text.splitlines()[:max_lines]:
                candidate = line.strip()
                if not candidate or candidate.startswith("#"):
                    continue
                try:
                    normalized = normalize_url(candidate)
                except ValueError:
                    continue
                urls.add(normalized)
                try:
                    host = urlsplit(normalized).hostname
                except ValueError:
                    host = None
                if host:
                    hosts.add(host.lower())
            if not urls:
                raise ProviderResponseError("OpenPhish feed contained no usable URLs", code="empty_feed")
            fetched_at = utcnow()
            feed = {
                "urls": urls,
                "hosts": hosts,
                "feed_size": len(urls),
                "feed_fetched_at": fetched_at,
                "feed_url": feed_url,
                "ttl": ttl,
            }
            self._feed_memory = (time.monotonic() + ttl, feed)
            if self.cache is not None:
                payload = {
                    "urls": sorted(urls),
                    "hosts": sorted(hosts),
                    "feed_size": len(urls),
                    "feed_fetched_at": fetched_at.isoformat(),
                }
                try:
                    await self.cache.set(cache_key, json.dumps(payload), ttl)
                except Exception:  # noqa: BLE001
                    pass
            return feed

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        feed = await self._load_feed(settings, ctx)
        fetched_at = feed["feed_fetched_at"]
        expires_at = fetched_at + timedelta(seconds=int(feed["ttl"]))
        base_details = {
            "feed_size": feed["feed_size"],
            "feed_fetched_at": iso(fetched_at),
            "membership_only": True,
        }
        matched_entry: str | None = None
        if indicator.indicator_type == "url":
            if indicator.normalized in feed["urls"]:
                matched_entry = indicator.normalized
        else:
            domain = indicator.normalized
            if domain in feed["hosts"]:
                matched_entry = domain
            else:
                for host in sorted(feed["hosts"]):
                    if domain.endswith("." + host):
                        matched_entry = host
                        break

        if matched_entry is not None:
            details = dict(base_details)
            details.update({"match": True, "matched_entry": matched_entry[:400]})
            return self.build_result(
                indicator,
                "malicious",
                "Listed in the current OpenPhish feed snapshot.",
                score=95.0 if indicator.indicator_type == "url" else 90.0,
                details=details,
                source_reported_at=fetched_at,
                expires_at=expires_at,
                reliability_hint=0.75,
            )

        details = dict(base_details)
        details["match"] = False
        return self.build_result(
            indicator,
            "clean",
            "Not present in the current OpenPhish feed snapshot (feed membership only; weak evidence of safety).",
            score=0.0,
            details=details,
            source_reported_at=fetched_at,
            expires_at=expires_at,
            reliability_hint=0.6,
        )


__all__ = ["FEED_DEFAULT_URL", "OpenPhishProvider"]
