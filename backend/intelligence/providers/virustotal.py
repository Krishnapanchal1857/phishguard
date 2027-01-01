"""VirusTotal API v3 adapter (URL, domain, IP, file hash).

Endpoints (x-apikey auth):
  * ``/api/v3/urls/{base64url}``  (URL identifier is the unpadded base64url of the URL)
  * ``/api/v3/domains/{domain}``
  * ``/api/v3/ip_addresses/{ip}``
  * ``/api/v3/files/{hash}``
"""

from __future__ import annotations

import base64
from urllib.parse import quote

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import check_response
from ._common import bounded_strings, iso, parse_datetime, safe_int


class VirusTotalProvider(ThreatIntelProvider):
    key = "virustotal"
    display_name = "VirusTotal"
    provider_version = "1.0.0"
    supported_types = ("url", "domain", "ip", "file_hash")
    requires_credentials = True
    required_env = ("VIRUSTOTAL_API_KEY",)
    secret_env = ("VIRUSTOTAL_API_KEY",)
    enabled_env = "VIRUSTOTAL_ENABLED"
    license_status = "review_required"
    license_notes = (
        "API v3 quota tiers and redistribution/automation terms must be reviewed and "
        "approved before enabling; keep VIRUSTOTAL_ENABLED=false until then."
    )
    reliability_hint = 0.85
    docs_url = "https://docs.virustotal.com/reference/overview"
    base_url = "https://www.virustotal.com"

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        api_key = settings.get("VIRUSTOTAL_API_KEY")
        headers = {"x-apikey": api_key, "Accept": "application/json"}
        kind = indicator.indicator_type
        if kind == "url":
            identifier = base64.urlsafe_b64encode(indicator.normalized.encode("utf-8")).decode("ascii").rstrip("=")
            path = f"/api/v3/urls/{identifier}"
            gui_url = f"https://www.virustotal.com/gui/url/{identifier}"
            subject = "URL"
        elif kind == "domain":
            identifier = quote(indicator.normalized, safe="")
            path = f"/api/v3/domains/{identifier}"
            gui_url = f"https://www.virustotal.com/gui/domain/{indicator.normalized}"
            subject = "domain"
        elif kind == "ip":
            identifier = quote(indicator.normalized, safe=":")
            path = f"/api/v3/ip_addresses/{identifier}"
            gui_url = f"https://www.virustotal.com/gui/ip-address/{indicator.normalized}"
            subject = "IP address"
        else:  # file_hash
            identifier = indicator.normalized
            path = f"/api/v3/files/{identifier}"
            gui_url = f"https://www.virustotal.com/gui/file/{identifier}"
            subject = "file hash"

        response = await self.http.get(f"{self.base_url}{path}", headers=headers, timeout=ctx.timeout)
        if response.status_code == 404:
            return self.build_result(
                indicator,
                "unknown",
                f"No VirusTotal report found for this {subject}.",
                details={"found": False, "http_status": 404},
                source_url=gui_url,
            )
        check_response(response)
        payload = self.parse_json(response)
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            from ..errors import ProviderResponseError

            raise ProviderResponseError("VirusTotal response is missing data.attributes")

        raw_stats = attributes.get("last_analysis_stats")
        if not isinstance(raw_stats, dict):
            from ..errors import ProviderResponseError

            raise ProviderResponseError("VirusTotal response is missing last_analysis_stats")

        malicious = max(0, safe_int(raw_stats.get("malicious")))
        suspicious = max(0, safe_int(raw_stats.get("suspicious")))
        harmless = max(0, safe_int(raw_stats.get("harmless")))
        undetected = max(0, safe_int(raw_stats.get("undetected")))
        timeout_engines = max(0, safe_int(raw_stats.get("timeout")))
        total = malicious + suspicious + harmless + undetected

        if malicious > 0 and total > 0:
            verdict = "malicious"
            score = min(100.0, 60.0 + 40.0 * malicious / total)
        elif suspicious > 0 and total > 0:
            verdict = "suspicious"
            score = max(20.0, min(59.0, 100.0 * suspicious / total))
        elif total > 0:
            verdict = "clean"
            score = 0.0
        else:
            verdict = "unknown"
            score = None

        reported_at = parse_datetime(attributes.get("last_analysis_date")) or parse_datetime(
            attributes.get("last_modification_date")
        )
        stats = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_engines,
        }
        if verdict == "unknown":
            summary = f"VirusTotal returned no completed engine analyses for this {subject}."
        else:
            summary = (
                f"VirusTotal: {malicious} malicious, {suspicious} suspicious, "
                f"{harmless} harmless, {undetected} undetected of {total} engines."
            )
        details = {
            "found": True,
            "stats": stats,
            "engines_total": total,
            "reputation": safe_int(attributes.get("reputation"), 0),
            "tags": bounded_strings(attributes.get("tags"), limit=10, item_limit=256),
            "last_analysis_date": iso(parse_datetime(attributes.get("last_analysis_date"))),
            "last_modification_date": iso(parse_datetime(attributes.get("last_modification_date"))),
        }
        return self.build_result(
            indicator,
            verdict,
            summary[:300],
            score=score,
            details=details,
            source_url=gui_url,
            source_reported_at=reported_at,
        )


__all__ = ["VirusTotalProvider"]
