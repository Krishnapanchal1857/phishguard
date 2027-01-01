"""AbuseIPDB adapter (IP addresses only).

``GET https://api.abuseipdb.com/api/v2/check`` with the ``Key`` header and query
parameters ``ipAddress`` and ``maxAgeInDays=90``. The provider's 0-100
``abuseConfidenceScore`` maps directly to the normalized score.
"""

from __future__ import annotations

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderResponseError, check_response
from ._common import bounded_strings, iso, parse_datetime, safe_float, safe_int

MALICIOUS_THRESHOLD = 75.0
SUSPICIOUS_THRESHOLD = 25.0


class AbuseIPDBProvider(ThreatIntelProvider):
    key = "abuseipdb"
    display_name = "AbuseIPDB"
    provider_version = "1.0.0"
    supported_types = ("ip",)
    requires_credentials = True
    required_env = ("ABUSEIPDB_API_KEY",)
    secret_env = ("ABUSEIPDB_API_KEY",)
    enabled_env = "ABUSEIPDB_ENABLED"
    license_status = "review_required"
    license_notes = "AbuseIPDB plan quota and commercial-use terms must be approved before enabling."
    reliability_hint = 0.8
    docs_url = "https://docs.abuseipdb.com/"
    base_url = "https://api.abuseipdb.com"

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        api_key = settings.get("ABUSEIPDB_API_KEY")
        response = await self.http.get(
            f"{self.base_url}/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": indicator.normalized, "maxAgeInDays": 90},
            timeout=ctx.timeout,
        )
        check_response(response)
        payload = self.parse_json(response)
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ProviderResponseError("AbuseIPDB response is missing data")

        confidence_raw = safe_float(data.get("abuseConfidenceScore"), 0.0) or 0.0
        confidence = max(0.0, min(100.0, confidence_raw))
        total_reports = max(0, safe_int(data.get("totalReports"), 0))
        whitelisted = data.get("isWhitelisted") is True
        last_reported = parse_datetime(data.get("lastReportedAt"))

        if whitelisted and confidence < SUSPICIOUS_THRESHOLD:
            verdict = "clean"
            summary = f"Address is whitelisted in AbuseIPDB (abuse confidence {confidence:.0f}/100)."
        elif confidence >= MALICIOUS_THRESHOLD:
            verdict = "malicious"
            summary = f"AbuseIPDB abuse confidence {confidence:.0f}/100 from {total_reports} report(s)."
        elif confidence >= SUSPICIOUS_THRESHOLD:
            verdict = "suspicious"
            summary = f"AbuseIPDB abuse confidence {confidence:.0f}/100 from {total_reports} report(s)."
        else:
            verdict = "clean"
            summary = f"Low AbuseIPDB abuse confidence ({confidence:.0f}/100) from {total_reports} report(s)."

        details = {
            "abuse_confidence_score": confidence,
            "total_reports": total_reports,
            "num_distinct_users": max(0, safe_int(data.get("numDistinctUsers"), 0)),
            "last_reported_at": iso(last_reported),
            "country_code": bounded_strings([data.get("countryCode")], limit=1, item_limit=8),
            "usage_type": (bounded_strings([data.get("usageType")], limit=1, item_limit=100) or [None])[0],
            "isp": (bounded_strings([data.get("isp")], limit=1, item_limit=120) or [None])[0],
            "domain": (bounded_strings([data.get("domain")], limit=1, item_limit=253) or [None])[0],
            "is_whitelisted": whitelisted,
            "is_public": data.get("isPublic"),
            "ip_version": safe_int(data.get("ipVersion"), 4),
            "hostnames": bounded_strings(data.get("hostnames"), limit=10, item_limit=253),
            "country_codes": bounded_strings([data.get("countryCode")], limit=1, item_limit=8),
        }
        # Keep country_code a scalar string for consumers.
        codes = details.pop("country_codes")
        details["country_code"] = codes[0] if codes else None
        return self.build_result(
            indicator,
            verdict,
            summary[:300],
            score=confidence,
            details=details,
            source_url=f"https://www.abuseipdb.com/check/{indicator.normalized}",
            source_reported_at=last_reported,
        )


__all__ = ["AbuseIPDBProvider", "MALICIOUS_THRESHOLD", "SUSPICIOUS_THRESHOLD"]
