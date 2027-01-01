"""DNS adapter (informational, verdict is always ``unknown``).

Uses ``dnspython``'s ``AsyncResolver`` (lazily imported; an injected
``resolver_factory`` is supported for tests). Lookups: A, AAAA, MX, NS, TXT, CNAME
for the domain plus TXT at ``_dmarc.<domain>``; SPF and DMARC records are extracted
from TXT. Disabled by default (``DNS_ENABLED=false``). The resolver is configured
through ``DNS_RESOLVER_URL`` (comma-separated nameserver addresses/URLs) or falls
back to the system resolver; production requires an approved resolver policy. This
resolver is separate from the sandbox's pinned-address resolver.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Callable

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import (
    ProviderDependencyError,
    ProviderError,
    ProviderNetworkError,
    ProviderResponseError,
    ProviderServerError,
    ProviderTimeoutError,
)
from ._common import bounded_strings

ROOT_RDTYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _rdata_text(rdata: Any, rdtype: str) -> str:
    if rdtype == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings is not None:
            try:
                return "".join(
                    s.decode("utf-8", "replace") if isinstance(s, (bytes, bytearray)) else str(s) for s in strings
                )
            except TypeError:
                pass
        text = str(rdata).strip()
        parts = _QUOTED_RE.findall(text)
        if parts:
            return "".join(parts).replace('\\"', '"')
        return text.strip('"')
    if rdtype == "MX":
        exchange = getattr(rdata, "exchange", None)
        preference = getattr(rdata, "preference", None)
        if exchange is not None and preference is not None:
            return f"{int(preference)} {str(exchange).rstrip('.')}"
    if rdtype in ("NS", "CNAME"):
        return str(rdata).strip().rstrip(".")
    return str(rdata).strip()


def _sort_mx(values: list[str]) -> list[str]:
    def key(item: str) -> tuple[int, str]:
        head, _, rest = item.partition(" ")
        try:
            return int(head), rest
        except ValueError:
            return 10**6, item

    return sorted(values, key=key)


def _cap_list(values: list[str], limit: int = 20, item_limit: int = 512) -> list[str]:
    return bounded_strings(values, limit=limit, item_limit=item_limit)


class DNSProvider(ThreatIntelProvider):
    key = "dns"
    display_name = "DNS records"
    provider_version = "1.0.0"
    supported_types = ("domain",)
    requires_credentials = False
    required_env: tuple[str, ...] = ()
    secret_env: tuple[str, ...] = ()
    enabled_env = "DNS_ENABLED"
    license_status = "review_required"
    license_notes = (
        "Resolver terms, DNSSEC-aware configuration and a separate resolver for sandbox pinning "
        "must be approved before enabling; DNS lookups are informational only."
    )
    reliability_hint = 0.9
    docs_url = "https://dnspython.readthedocs.io/"
    is_verdict_provider = False

    def __init__(self, *args: Any, resolver_factory: Callable[[], Any] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._resolver_factory = resolver_factory

    def _make_resolver(self, settings: Settings) -> tuple[Any, str]:
        if self._resolver_factory is not None:
            return self._resolver_factory(), "injected"
        try:
            import dns.asyncresolver  # type: ignore[import-not-found]
        except Exception as exc:  # noqa: BLE001
            raise ProviderDependencyError("dnspython is required for the DNS provider") from exc
        resolver_url = settings.get("DNS_RESOLVER_URL").strip()
        if not resolver_url:
            try:
                return dns.asyncresolver.Resolver(configure=True), "system"
            except Exception as exc:  # noqa: BLE001
                raise ProviderError(
                    "resolver_unavailable", "system DNS resolver configuration is unavailable", counts_as_failure=True
                ) from exc
        nameservers = [part.strip() for part in resolver_url.split(",") if part.strip()]
        try:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = nameservers
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(
                "invalid_configuration",
                "DNS_RESOLVER_URL is not a valid resolver address or URL",
                counts_as_failure=False,
            ) from exc
        return resolver, resolver_url[:200]

    async def _resolve_one(self, resolver: Any, name: str, rdtype: str, timeout: float) -> dict[str, Any]:
        try:
            try:
                answers = await resolver.resolve(name, rdtype, lifetime=timeout)
            except TypeError:
                answers = await resolver.resolve(name, rdtype)
            values = [_rdata_text(rdata, rdtype) for rdata in answers]
            return {"status": "ok", "values": values, "error": None}
        except Exception as exc:  # noqa: BLE001 - resolver exception classes are optional
            exc_name = type(exc).__name__
            if exc_name == "NXDOMAIN":
                return {"status": "nxdomain", "values": [], "error": None}
            if exc_name == "NoAnswer":
                return {"status": "nodata", "values": [], "error": None}
            if exc_name == "NoNameservers":
                return {"status": "error", "values": [], "error": ProviderServerError(503, "DNS resolver returned no nameservers")}
            if exc_name in ("LifetimeTimeout", "Timeout") or isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
                return {"status": "error", "values": [], "error": ProviderTimeoutError("DNS lookup timed out")}
            if exc_name in ("FormError", "BadResponse", "UnexpectedEnd"):
                return {"status": "error", "values": [], "error": ProviderResponseError(f"DNS resolver returned an invalid response ({exc_name})")}
            return {"status": "error", "values": [], "error": ProviderNetworkError(f"DNS resolution failed ({exc_name})")}

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        domain = indicator.normalized
        resolver, resolver_label = self._make_resolver(settings)
        dmarc_name = f"_dmarc.{domain}"

        jobs: list[tuple[str, str, str]] = [(f"root:{rdtype}", domain, rdtype) for rdtype in ROOT_RDTYPES]
        jobs.append(("dmarc:TXT", dmarc_name, "TXT"))
        results = await asyncio.gather(
            *(self._resolve_one(resolver, qname, rdtype, ctx.timeout) for _, qname, rdtype in jobs)
        )
        by_label = {label: result for (label, _, _), result in zip(jobs, results)}

        errors: list[ProviderError] = [r["error"] for r in results if r["status"] == "error" and r["error"] is not None]
        if errors and len(errors) == len(results):
            for preferred in (ProviderTimeoutError, ProviderServerError, ProviderNetworkError, ProviderResponseError):
                for err in errors:
                    if isinstance(err, preferred):
                        raise err
            raise errors[0]

        records: dict[str, list[str]] = {}
        for rdtype in ROOT_RDTYPES:
            result = by_label[f"root:{rdtype}"]
            values = list(result["values"]) if result["status"] == "ok" else []
            if rdtype == "MX":
                values = _sort_mx(values)
            records[rdtype] = _cap_list(values)

        txt_values = list(by_label["root:TXT"]["values"]) if by_label["root:TXT"]["status"] == "ok" else []
        spf = _cap_list([text for text in txt_values if text.strip().lower().startswith("v=spf1")], limit=5)
        dmarc_values = list(by_label["dmarc:TXT"]["values"]) if by_label["dmarc:TXT"]["status"] == "ok" else []
        dmarc = _cap_list([text for text in dmarc_values if text.strip().lower().startswith("v=dmarc1")], limit=5)

        query_errors = {
            label: (result["error"].code if result["error"] is not None else "error")
            for label, result in by_label.items()
            if result["status"] == "error"
        }
        any_values = any(records[t] for t in ROOT_RDTYPES) or bool(spf) or bool(dmarc)
        a_status = by_label["root:A"]["status"]
        aaaa_status = by_label["root:AAAA"]["status"]
        nxdomain = a_status == "nxdomain" and aaaa_status in ("nxdomain", "nodata") and not any_values

        # No usable data at all and resolver errors occurred: surface as provider error.
        if not any_values and not nxdomain and errors:
            for preferred in (ProviderTimeoutError, ProviderServerError, ProviderNetworkError, ProviderResponseError):
                for err in errors:
                    if isinstance(err, preferred):
                        raise err
            raise errors[0]

        if nxdomain:
            summary = "Domain does not exist (NXDOMAIN) according to DNS."
        elif not any_values:
            summary = "No DNS records were returned for this domain."
        else:
            parts = [f"{rdtype}={len(records[rdtype])}" for rdtype in ROOT_RDTYPES]
            parts.append(f"SPF={'yes' if spf else 'no'}")
            parts.append(f"DMARC={'yes' if dmarc else 'no'}")
            summary = "DNS records retrieved: " + ", ".join(parts) + "."

        details = {
            "records": records,
            "spf": spf,
            "dmarc": dmarc,
            "nxdomain": nxdomain,
            "resolver": resolver_label,
            "query_errors": query_errors,
            "is_verdict_provider": False,
        }
        return self.build_result(indicator, "unknown", summary[:300], details=details)


__all__ = ["DNSProvider", "ROOT_RDTYPES"]
