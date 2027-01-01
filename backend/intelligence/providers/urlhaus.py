"""URLhaus (abuse.ch) adapter for URL and host lookups.

Endpoints (form-encoded POST; optional ``Auth-Key`` header per current abuse.ch API):
  * ``POST /v1/url/``  with ``url=<normalized>``
  * ``POST /v1/host/`` with ``host=<normalized domain>``
"""

from __future__ import annotations

from typing import Any

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderBadRequestError, ProviderResponseError, check_response
from ._common import bounded_string, bounded_strings, iso, parse_datetime, safe_int


class URLhausProvider(ThreatIntelProvider):
    key = "urlhaus"
    display_name = "URLhaus (abuse.ch)"
    provider_version = "1.0.0"
    supported_types = ("url", "domain")
    requires_credentials = False  # Auth-Key is optional but supported when supplied
    required_env: tuple[str, ...] = ()
    secret_env = ("URLHAUS_AUTH_KEY",)
    enabled_env = "URLHAUS_ENABLED"
    license_status = "review_required"
    license_notes = (
        "abuse.ch URLhaus acceptable-use and commercial terms must be confirmed before enabling. "
        "An Auth-Key is sent when configured; never scrape the web UI."
    )
    reliability_hint = 0.9
    docs_url = "https://urlhaus-api.abuse.ch/"
    base_url = "https://urlhaus-api.abuse.ch"

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        headers = {"Accept": "application/json"}
        auth_key = settings.get("URLHAUS_AUTH_KEY")
        if auth_key:
            headers["Auth-Key"] = auth_key

        if indicator.indicator_type == "url":
            response = await self.http.post(
                f"{self.base_url}/v1/url/",
                headers=headers,
                data={"url": indicator.normalized},
                timeout=ctx.timeout,
            )
        else:
            response = await self.http.post(
                f"{self.base_url}/v1/host/",
                headers=headers,
                data={"host": indicator.normalized},
                timeout=ctx.timeout,
            )
        check_response(response)
        payload = self.parse_json(response)
        status = str(payload.get("query_status") or "").strip().lower()
        if not status:
            raise ProviderResponseError("URLhaus response is missing query_status")
        if status == "no_results":
            return self.build_result(
                indicator,
                "clean",
                "Not listed in URLhaus.",
                score=0.0,
                details={"query_status": "no_results", "found": False},
            )
        if status != "ok":
            if status.startswith("invalid") or status.startswith("illegal"):
                raise ProviderBadRequestError(f"URLhaus rejected the indicator (query_status={status[:40]})")
            raise ProviderResponseError(f"Unexpected URLhaus query_status: {status[:40]}")

        if indicator.indicator_type == "url":
            if not any(payload.get(k) for k in ("url_status", "threat", "urlhaus_reference", "urlhaus_id", "id", "url")):
                raise ProviderResponseError("URLhaus ok response is missing URL details")
            return self._url_result(indicator, payload)
        if not any(payload.get(k) for k in ("urls", "urls_count", "host", "urlhaus_reference")):
            raise ProviderResponseError("URLhaus ok response is missing host details")
        return self._host_result(indicator, payload)

    def _url_result(self, indicator: NormalizedIndicator, payload: dict[str, Any]) -> ProviderResult:
        url_status = str(payload.get("url_status") or payload.get("url_status_reason") or "").strip().lower()
        threat = bounded_string(payload.get("threat"), 80)
        reference = bounded_string(payload.get("urlhaus_reference"), 500)
        blacklists = payload.get("blacklists") if isinstance(payload.get("blacklists"), dict) else {}
        online = url_status == "online"
        score = 95.0 if online else 85.0
        summary = f"URLhaus lists this URL as {url_status or 'listed'}"
        if threat:
            summary += f" (threat: {threat})"
        summary += "."
        details = {
            "found": True,
            "query_status": "ok",
            "url_status": url_status or None,
            "threat": threat,
            "tags": bounded_strings(payload.get("tags"), limit=10, item_limit=64),
            "urlhaus_id": bounded_string(payload.get("urlhaus_id") or payload.get("id"), 64),
            "urlhaus_reference": reference,
            "blacklists": {
                str(k)[:32]: bool(v) for k, v in list(blacklists.items())[:10] if isinstance(k, str)
            },
            "date_added": iso(parse_datetime(payload.get("date_added"))),
        }
        return self.build_result(
            indicator,
            "malicious",
            summary[:300],
            score=score,
            details=details,
            source_url=reference,
            source_reported_at=parse_datetime(payload.get("date_added")),
        )

    def _host_result(self, indicator: NormalizedIndicator, payload: dict[str, Any]) -> ProviderResult:
        raw_urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
        urls = [entry for entry in raw_urls if isinstance(entry, dict)][:200]
        urls_count = max(safe_int(payload.get("urls_count"), len(urls)), len(urls))
        online_count = sum(1 for entry in urls if str(entry.get("url_status") or "").lower() == "online")
        reference = bounded_string(payload.get("urlhaus_reference"), 500)
        blacklists = payload.get("blacklists") if isinstance(payload.get("blacklists"), dict) else {}
        samples = [
            {
                "url": bounded_string(entry.get("url"), 400),
                "url_status": bounded_string(entry.get("url_status"), 32),
                "threat": bounded_string(entry.get("threat"), 80),
                "date_added": iso(parse_datetime(entry.get("date_added"))),
            }
            for entry in urls[:5]
        ]
        details = {
            "found": True,
            "query_status": "ok",
            "host": bounded_string(payload.get("host") or indicator.normalized, 253),
            "urls_count": urls_count,
            "online_urls_count": online_count if urls else None,
            "sample_urls": samples,
            "tags": bounded_strings(payload.get("tags"), limit=10, item_limit=64),
            "blacklists": {
                str(k)[:32]: bool(v) for k, v in list(blacklists.items())[:10] if isinstance(k, str)
            },
            "firstseen": iso(parse_datetime(payload.get("firstseen"))),
            "urlhaus_reference": reference,
        }
        if urls_count <= 0 and not payload.get("firstseen") and not reference:
            # A syntactically "ok" response with no evidence of the host is not a listing.
            return self.build_result(
                indicator,
                "unknown",
                "URLhaus returned an empty host record.",
                details=details,
            )
        online = online_count > 0
        summary = f"URLhaus lists {urls_count} malicious URL(s) on this host"
        summary += " (including online entries)." if online else "."
        return self.build_result(
            indicator,
            "malicious",
            summary[:300],
            score=95.0 if online else 85.0,
            details=details,
            source_url=reference,
            source_reported_at=parse_datetime(payload.get("firstseen")) or parse_datetime(payload.get("date_added")),
        )


__all__ = ["URLhausProvider"]
