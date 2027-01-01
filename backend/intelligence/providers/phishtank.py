"""PhishTank adapter (URL check via the documented checkurl API; no scraping).

``POST https://checkurl.phishtank.com/checkurl/`` with form fields ``url``,
``format=json`` and the registered ``app_key``. The API key is a credential; the
adapter stays disabled and reports ``not_configured`` until the flag is set and the
key is present.
"""

from __future__ import annotations

from typing import Any

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderResponseError, check_response
from ._common import bounded_string, iso, parse_datetime


class PhishTankProvider(ThreatIntelProvider):
    key = "phishtank"
    display_name = "PhishTank"
    provider_version = "1.0.0"
    supported_types = ("url",)
    requires_credentials = True
    required_env = ("PHISHTANK_APP_KEY",)
    secret_env = ("PHISHTANK_APP_KEY",)
    enabled_env = "PHISHTANK_ENABLED"
    license_status = "review_required"
    license_notes = (
        "Confirm current PhishTank API availability and commercial-use permission before enabling; "
        "only the documented API is used (no scraping)."
    )
    reliability_hint = 0.8
    docs_url = "https://phishtank.org/api_info.php"
    base_url = "https://checkurl.phishtank.com"

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        app_key = settings.get("PHISHTANK_APP_KEY")
        response = await self.http.post(
            f"{self.base_url}/checkurl/",
            headers={
                "Accept": "application/json",
                "User-Agent": "phishtank/phishguard-ai-1.0",
            },
            data={"url": indicator.normalized, "format": "json", "app_key": app_key},
            timeout=ctx.timeout,
        )
        check_response(response)
        payload = self.parse_json(response)
        results = payload.get("results")
        if not isinstance(results, dict):
            raise ProviderResponseError("PhishTank response is missing results")

        in_database = results.get("in_database") is True
        valid = results.get("valid") is True
        verified = str(results.get("verified") or "").strip().lower()
        phish_id = results.get("phish_id")
        detail_page = bounded_string(results.get("phish_detail_page") or results.get("phish_detail_url"), 500)
        source_url = detail_page if detail_page and detail_page.startswith(("http://", "https://")) else "https://phishtank.org/"
        submitted_at = parse_datetime(results.get("submitted_at"))
        verified_at = parse_datetime(results.get("verified_at"))
        reported_at = verified_at or submitted_at

        details: dict[str, Any] = {
            "in_database": in_database,
            "valid": valid,
            "verified": verified or None,
            "phish_id": bounded_string(phish_id, 64) if phish_id is not None else None,
            "phish_detail_page": detail_page,
            "target": bounded_string(results.get("target"), 253),
            "submitted_at": iso(submitted_at),
            "verified_at": iso(verified_at),
        }

        if not in_database:
            return self.build_result(
                indicator,
                "clean",
                "Not present in the PhishTank database.",
                score=0.0,
                details=details,
                source_url=source_url,
            )
        if valid or verified == "yes":
            return self.build_result(
                indicator,
                "malicious",
                "Verified phishing URL in PhishTank.",
                score=95.0,
                details=details,
                source_url=source_url,
                source_reported_at=reported_at,
            )
        return self.build_result(
            indicator,
            "suspicious",
            "URL is present in PhishTank but is not verified as phishing.",
            score=55.0,
            details=details,
            source_url=source_url,
            source_reported_at=reported_at,
        )


__all__ = ["PhishTankProvider"]
