"""Google Web Risk ``uris:search`` adapter (URL).

Auth options, in order:
  1. ``GOOGLE_WEB_RISK_API_KEY``  -> ``key=<api key>`` query parameter.
  2. ``GOOGLE_WEB_RISK_ACCESS_TOKEN`` -> ``Authorization: Bearer`` header.
  3. ``GOOGLE_APPLICATION_CREDENTIALS`` (service-account JSON) -> OAuth token minted
     through the optional ``google-auth`` package (never logged or cached to disk).

Queried threat types: MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any
from urllib.parse import quote

from schemas.intelligence import NormalizedIndicator, ProviderResult
from ..base import ProviderContext, ThreatIntelProvider
from ..config import Settings
from ..errors import ProviderAuthError, check_response
from ._common import bounded_strings, iso, parse_datetime

THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
_SCOPE = "https://www.googleapis.com/auth/cloud-platform"


def _mint_service_account_token(credentials_path: str) -> str:
    """Blocking token mint (run in a worker thread). Requires optional google-auth."""
    if not os.path.isfile(credentials_path):
        raise ProviderAuthError(401, "GOOGLE_APPLICATION_CREDENTIALS file does not exist")
    try:
        from google.auth.transport.requests import Request  # type: ignore[import-not-found]
        from google.oauth2 import service_account  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001
        raise ProviderAuthError(
            401,
            "Google service-account libraries are unavailable; use GOOGLE_WEB_RISK_API_KEY or GOOGLE_WEB_RISK_ACCESS_TOKEN",
        ) from exc
    try:
        credentials = service_account.Credentials.from_service_account_file(credentials_path, scopes=[_SCOPE])
        credentials.refresh(Request())
    except Exception as exc:  # noqa: BLE001
        raise ProviderAuthError(401, "Failed to obtain a Google access token from the service account") from exc
    token = getattr(credentials, "token", None)
    if not token:
        raise ProviderAuthError(401, "Google service account did not return an access token")
    return str(token)


class GoogleWebRiskProvider(ThreatIntelProvider):
    key = "google_web_risk"
    display_name = "Google Web Risk"
    provider_version = "1.0.0"
    supported_types = ("url",)
    requires_credentials = True
    required_env: tuple[str, ...] = ()
    secret_env = ("GOOGLE_WEB_RISK_API_KEY", "GOOGLE_WEB_RISK_ACCESS_TOKEN")
    enabled_env = "GOOGLE_WEB_RISK_ENABLED"
    license_status = "review_required"
    license_notes = (
        "Commercial Google Cloud Web Risk terms, quota and billing must be approved before enabling. "
        "Project/credential variables follow .env.example (GOOGLE_WEB_RISK_PROJECT_ID, GOOGLE_APPLICATION_CREDENTIALS)."
    )
    reliability_hint = 0.9
    docs_url = "https://cloud.google.com/web-risk/docs/urls-search"
    base_url = "https://webrisk.googleapis.com"

    def missing_credentials(self, settings: Settings | None = None) -> list[str]:
        cfg = self.settings_for(settings)
        has_any = any(
            cfg.get(name)
            for name in (
                "GOOGLE_WEB_RISK_API_KEY",
                "GOOGLE_WEB_RISK_ACCESS_TOKEN",
                "GOOGLE_APPLICATION_CREDENTIALS",
            )
        )
        if has_any:
            return []
        return ["GOOGLE_WEB_RISK_API_KEY|GOOGLE_WEB_RISK_ACCESS_TOKEN|GOOGLE_APPLICATION_CREDENTIALS"]

    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        params: list[tuple[str, str]] = [("uri", indicator.normalized)]
        params.extend(("threatTypes", threat) for threat in THREAT_TYPES)
        headers = {"Accept": "application/json"}

        api_key = settings.get("GOOGLE_WEB_RISK_API_KEY")
        access_token = settings.get("GOOGLE_WEB_RISK_ACCESS_TOKEN")
        credentials_path = settings.get("GOOGLE_APPLICATION_CREDENTIALS")
        if api_key:
            params.append(("key", api_key))
        elif access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        elif credentials_path:
            token = await asyncio.to_thread(_mint_service_account_token, credentials_path)
            headers["Authorization"] = f"Bearer {token}"
        else:
            raise ProviderAuthError(401, "No Google Web Risk credential is configured")

        response = await self.http.get(
            f"{self.base_url}/v1/uris:search",
            headers=headers,
            params=params,
            timeout=ctx.timeout,
        )
        if response.status_code == 400 and "api key" in (response.text or "").lower()[:500]:
            raise ProviderAuthError(400, "Google Web Risk rejected the API key")
        check_response(response)
        payload = self.parse_json(response)
        threat = payload.get("threat")
        if threat is not None and not isinstance(threat, dict):
            from ..errors import ProviderResponseError

            raise ProviderResponseError("Google Web Risk 'threat' field is not an object")
        match_types = bounded_strings((threat or {}).get("threatTypes"), limit=10, item_limit=64)
        expire_time = parse_datetime((threat or {}).get("expireTime"))
        search_url = f"https://transparencyreport.google.com/safe-browsing/search?url={quote(indicator.normalized, safe='')}"

        if not match_types:
            return self.build_result(
                indicator,
                "clean",
                "No Google Web Risk threat match for this URL.",
                score=0.0,
                details={"match": False, "threat_types": [], "expire_time": None},
                source_url=search_url,
            )

        score = 95.0 if "SOCIAL_ENGINEERING" in match_types else 90.0
        return self.build_result(
            indicator,
            "malicious",
            f"Google Web Risk matched threat types: {', '.join(match_types)}.",
            score=score,
            details={
                "match": True,
                "threat_types": match_types,
                "expire_time": iso(expire_time),
                "queried_threat_types": list(THREAT_TYPES),
            },
            source_url=search_url,
            expires_at=expire_time,
        )


__all__ = ["GoogleWebRiskProvider", "THREAT_TYPES"]
