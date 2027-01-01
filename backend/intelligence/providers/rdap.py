"""RDAP adapter (domain registration data; informational, never a verdict).

Flow: fetch and cache the IANA DNS bootstrap (``RDAP_BOOTSTRAP_URL``, default
``https://data.iana.org/rdap/dns.json``, TTL 24 h), find the registry base URL for the
domain's TLD, then ``GET {base}/domain/{domain}`` and normalize registrar, events,
statuses, nameservers and DNSSEC delegation. Verdict is always ``unknown`` with a
high reliability hint because RDAP describes registration facts, not malice.

Must stay disabled (``RDAP_ENABLED=false``) until endpoint policy, registry rate
limits and caching terms are approved.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any
from urllib.parse import quote

from schemas.intelligence import NormalizedIndicator, ProviderResult, utcnow
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderResponseError, check_response
from ._common import bounded_string, bounded_strings, iso, parse_datetime

BOOTSTRAP_DEFAULT_URL = "https://data.iana.org/rdap/dns.json"


def _vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, (list, tuple)) and len(vcard) >= 2 and isinstance(vcard[1], (list, tuple)):
        for prop in vcard[1]:
            if isinstance(prop, (list, tuple)) and len(prop) >= 4 and str(prop[0]).strip().lower() == "fn":
                value = prop[3]
                if isinstance(value, str) and value.strip():
                    return bounded_string(value.strip(), 200)
    return None


def parse_bootstrap_services(payload: dict[str, Any]) -> dict[str, str]:
    """Return ``{tld: base_url}`` from an IANA RDAP bootstrap document."""
    services = payload.get("services")
    if not isinstance(services, list):
        raise ProviderResponseError("RDAP bootstrap response is missing services")
    entries: dict[str, str] = {}
    for service in services:
        if not isinstance(service, (list, tuple)) or len(service) < 2:
            continue
        tlds, urls = service[0], service[1]
        if not isinstance(tlds, (list, tuple)) or not isinstance(urls, (list, tuple)):
            continue
        base = next((u for u in urls if isinstance(u, str) and u.startswith(("https://", "http://"))), None)
        if not base:
            continue
        normalized_base = base.rstrip("/")
        for tld in tlds:
            if isinstance(tld, str) and tld.strip():
                entries[tld.strip().lower().lstrip(".")] = normalized_base
    if not entries:
        raise ProviderResponseError("RDAP bootstrap response contained no usable DNS services")
    return entries


class RDAPProvider(ThreatIntelProvider):
    key = "rdap"
    display_name = "RDAP (registry data)"
    provider_version = "1.0.0"
    supported_types = ("domain",)
    requires_credentials = False
    required_env: tuple[str, ...] = ()
    secret_env: tuple[str, ...] = ()
    enabled_env = "RDAP_ENABLED"
    license_status = "review_required"
    license_notes = (
        "Endpoint policy, registry rate limits and caching terms must be approved before enabling. "
        "Uses only the IANA bootstrap and authoritative registry RDAP endpoints."
    )
    reliability_hint = 0.95
    docs_url = "https://www.icann.org/rdap"
    base_url = BOOTSTRAP_DEFAULT_URL
    is_verdict_provider = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._bootstrap_memory: tuple[str, float, dict[str, str]] | None = None
        self._bootstrap_lock: asyncio.Lock | None = None

    async def _bootstrap(self, settings: Settings, ctx: ProviderContext) -> dict[str, str]:
        url = settings.get("RDAP_BOOTSTRAP_URL") or self.base_url
        if not url.startswith(("http://", "https://")):
            raise ProviderResponseError("RDAP_BOOTSTRAP_URL must be an http(s) URL", code="invalid_configuration")
        ttl = settings.integer("RDAP_BOOTSTRAP_TTL_SECONDS", 86_400, minimum=60, maximum=7 * 86_400)
        now = time.monotonic()
        if self._bootstrap_memory is not None:
            mem_url, expires_mono, mem_entries = self._bootstrap_memory
            if mem_url == url and expires_mono > now:
                return mem_entries

        cache_key = "rdap:bootstrap:" + hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
        if self.cache is not None:
            try:
                cached = await self.cache.get(cache_key)
            except Exception:  # noqa: BLE001
                cached = None
            if cached:
                try:
                    data = json.loads(cached)
                    entries = data.get("entries")
                    fetched = parse_datetime(data.get("fetched_at")) or utcnow()
                    remaining = ttl - (utcnow() - fetched).total_seconds()
                    if remaining > 0 and isinstance(entries, dict) and entries:
                        self._bootstrap_memory = (url, now + remaining, dict(entries))
                        return dict(entries)
                except Exception:  # noqa: BLE001
                    pass

        if self._bootstrap_lock is None:
            self._bootstrap_lock = asyncio.Lock()
        async with self._bootstrap_lock:
            if self._bootstrap_memory is not None:
                mem_url, expires_mono, mem_entries = self._bootstrap_memory
                if mem_url == url and expires_mono > time.monotonic():
                    return mem_entries
            response = await self.http.get(url, headers={"Accept": "application/json"}, timeout=ctx.timeout)
            check_response(response)
            entries = parse_bootstrap_services(self.parse_json(response))
            self._bootstrap_memory = (url, time.monotonic() + ttl, entries)
            if self.cache is not None:
                try:
                    await self.cache.set(
                        cache_key,
                        json.dumps({"entries": entries, "fetched_at": utcnow().isoformat()}),
                        ttl,
                    )
                except Exception:  # noqa: BLE001
                    pass
            return entries

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        domain = indicator.normalized
        tld = domain.rsplit(".", 1)[-1]
        entries = await self._bootstrap(settings, ctx)
        base = entries.get(tld)
        if not base:
            return self.build_result(
                indicator,
                "unknown",
                f"No RDAP bootstrap service is registered for .{tld}.",
                details={"found": False, "bootstrap_missing": True, "tld": tld, "is_verdict_provider": False},
            )
        query_url = f"{base.rstrip('/')}/domain/{quote(domain, safe='')}"
        response = await self.http.get(
            query_url,
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=ctx.timeout,
        )
        if response.status_code == 404:
            return self.build_result(
                indicator,
                "unknown",
                "No RDAP record found for this domain.",
                details={"found": False, "http_status": 404, "is_verdict_provider": False},
                source_url=query_url,
            )
        check_response(response)
        payload = self.parse_json(response)

        events: dict[str, str] = {}
        event_dates: dict[str, Any] = {}
        raw_events = payload.get("events")
        if isinstance(raw_events, list):
            for event in raw_events:
                if not isinstance(event, dict):
                    continue
                action = str(event.get("eventAction") or "").strip().lower()
                if not action or len(action) > 64:
                    continue
                parsed = parse_datetime(event.get("eventDate"))
                if parsed is not None and action not in events:
                    events[action] = iso(parsed) or ""
                    event_dates[action] = parsed

        registrars: list[str] = []
        raw_entities = payload.get("entities")
        if isinstance(raw_entities, list):
            for entity in raw_entities:
                if not isinstance(entity, dict):
                    continue
                roles = entity.get("roles")
                if not isinstance(roles, (list, tuple)) or "registrar" not in [str(r).lower() for r in roles]:
                    continue
                name = _vcard_fn(entity) or bounded_string(entity.get("handle"), 120)
                if name and name not in registrars:
                    registrars.append(name)
                if len(registrars) >= 5:
                    break

        nameservers: list[str] = []
        raw_nameservers = payload.get("nameservers")
        if isinstance(raw_nameservers, list):
            for ns in raw_nameservers:
                if isinstance(ns, dict) and isinstance(ns.get("ldhName"), str):
                    nameservers.append(ns["ldhName"].rstrip(".").lower())
        nameservers = bounded_strings(nameservers, limit=12, item_limit=253)

        secure_dns = payload.get("secureDNS")
        delegated = bool(secure_dns.get("delegationSigned")) if isinstance(secure_dns, dict) else None

        registration = event_dates.get("registration")
        age_days: int | None = None
        if registration is not None:
            age_days = max(0, int((utcnow() - registration).total_seconds() // 86_400))

        registrar = registrars[0] if registrars else None
        if registrar and registration is not None:
            summary = f"RDAP: registered {registration.date().isoformat()} via {registrar}"
            summary += f"; domain age {age_days} days." if age_days is not None else "."
        elif registration is not None:
            summary = f"RDAP: domain registered {registration.date().isoformat()}; age {age_days} days."
        elif registrar:
            summary = f"RDAP: registrar {registrar}."
        else:
            summary = "RDAP registration record retrieved."

        details = {
            "found": True,
            "ldh_name": bounded_string(payload.get("ldhName") or domain, 253),
            "unicode_name": bounded_string(payload.get("unicodeName"), 253),
            "statuses": bounded_strings(payload.get("status"), limit=20, item_limit=80),
            "events": events,
            "registrar": registrar,
            "registrars": registrars,
            "nameservers": nameservers,
            "secure_dns_delegated": delegated,
            "domain_age_days": age_days,
            "is_verdict_provider": False,
        }
        return self.build_result(
            indicator,
            "unknown",
            summary[:300],
            details=details,
            source_url=query_url,
        )


__all__ = ["BOOTSTRAP_DEFAULT_URL", "RDAPProvider", "parse_bootstrap_services"]
