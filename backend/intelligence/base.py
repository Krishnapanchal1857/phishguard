"""Abstract threat-intelligence provider adapter contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping

from schemas.intelligence import NormalizedIndicator, ProviderResult, Verdict, utcnow
from .cache import credential_fingerprint
from .config import Settings, load_settings
from .errors import ProviderResponseError
from .http import HttpClient


@dataclass
class ProviderContext:
    """Per-lookup execution context (timeout is enforced by the registry)."""

    timeout_seconds: float = 8.0
    request_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def timeout(self) -> float:
        return max(0.1, float(self.timeout_seconds))


def clamp_score(value: float | None) -> float | None:
    if value is None:
        return None
    return round(max(0.0, min(100.0, float(value))), 2)


class ThreatIntelProvider(ABC):
    """Base class for all provider adapters.

    Subclasses declare metadata as class attributes and implement :meth:`_lookup`.
    ``lookup`` and the registry share the same configuration gate.
    """

    key: str = ""
    display_name: str = ""
    provider_version: str = "1.0.0"
    supported_types: tuple[str, ...] = ()
    requires_credentials: bool = False
    #: Env vars that must be non-empty for the adapter to be usable.
    required_env: tuple[str, ...] = ()
    #: Env vars that are secret and contribute to the cache credential scope.
    secret_env: tuple[str, ...] = ()
    enabled_env: str = ""
    license_status: str = "review_required"
    license_notes: str = "License/terms review outstanding; keep disabled until approved."
    reliability_hint: float = 0.5
    docs_url: str | None = None
    notes: str = ""
    is_verdict_provider: bool = True
    base_url: str = ""

    def __init__(self, http: HttpClient, settings: Settings | None = None, cache: Any | None = None) -> None:
        self.http = http
        self._settings = settings
        self.cache = cache

    # -- configuration -------------------------------------------------------
    def settings_for(self, settings: Settings | None = None) -> Settings:
        return settings or self._settings or load_settings()

    def is_enabled(self, settings: Settings | None = None) -> bool:
        cfg = self.settings_for(settings)
        if not cfg.ti_enabled:
            return False
        return cfg.flag(self.enabled_env, False)

    def missing_credentials(self, settings: Settings | None = None) -> list[str]:
        cfg = self.settings_for(settings)
        return [name for name in self.required_env if not cfg.get(name)]

    def is_configured(self, settings: Settings | None = None) -> bool:
        return self.is_enabled(settings) and not self.missing_credentials(settings)

    def credential_scope(self, settings: Settings | None = None) -> str:
        cfg = self.settings_for(settings)
        names = tuple(dict.fromkeys((*self.secret_env, *self.required_env)))
        return credential_fingerprint(*(cfg.get(name) for name in names))

    def not_configured_reason(self, settings: Settings | None = None) -> str:
        cfg = self.settings_for(settings)
        if not cfg.ti_enabled:
            return "Threat intelligence is disabled globally (TI_ENABLED=false)."
        if not cfg.flag(self.enabled_env, False):
            return f"{self.display_name} is disabled ({self.enabled_env}=false)."
        missing = self.missing_credentials(cfg)
        if missing:
            return f"{self.display_name} is enabled but missing credentials: {', '.join(missing)}."
        return f"{self.display_name} is not configured."

    def not_configured_result(self, indicator: NormalizedIndicator, settings: Settings | None = None) -> ProviderResult:
        cfg = self.settings_for(settings)
        enabled = cfg.ti_enabled and cfg.flag(self.enabled_env, False)
        missing = self.missing_credentials(cfg) if enabled else []
        return self.build_result(
            indicator,
            "not_configured",
            self.not_configured_reason(cfg),
            error_code="not_configured",
            details={
                "enabled": enabled,
                "missing_credentials": missing,
            },
        )

    def unsupported_result(self, indicator: NormalizedIndicator, summary: str | None = None) -> ProviderResult:
        return self.build_result(
            indicator,
            "error",
            summary or f"{self.display_name} does not support '{indicator.indicator_type}' indicators.",
            error_code="unsupported_indicator_type",
            details={"supported_types": list(self.supported_types)},
        )

    # -- result helpers ------------------------------------------------------
    def build_result(
        self,
        indicator: NormalizedIndicator,
        verdict: Verdict,
        summary: str,
        *,
        score: float | None = None,
        details: Mapping[str, Any] | None = None,
        source_url: str | None = None,
        source_reported_at: datetime | None = None,
        expires_at: datetime | None = None,
        error_code: str | None = None,
        reliability_hint: float | None = None,
        raw_ref: str | None = None,
        rate_limit: dict[str, Any] | None = None,
        fetched_at: datetime | None = None,
    ) -> ProviderResult:
        return ProviderResult(
            provider_key=self.key,
            provider_version=self.provider_version,
            indicator_type=indicator.indicator_type,
            verdict=verdict,
            score=clamp_score(score) if verdict in ("malicious", "suspicious", "clean") else None,
            reliability_hint=self.reliability_hint if reliability_hint is None else reliability_hint,
            summary=summary,
            details=dict(details or {}),
            source_url=source_url,
            source_reported_at=source_reported_at,
            fetched_at=fetched_at or utcnow(),
            expires_at=expires_at,
            raw_ref=raw_ref,
            rate_limit=rate_limit,
            error_code=error_code,
        )

    async def lookup(self, indicator: NormalizedIndicator, ctx: ProviderContext | None = None) -> ProviderResult:
        """Configuration-gated entry point used by the registry and direct callers."""
        context = ctx or ProviderContext()
        settings = self.settings_for(None)
        if not self.is_configured(settings):
            return self.not_configured_result(indicator, settings)
        if indicator.indicator_type not in self.supported_types:
            return self.unsupported_result(indicator)
        return await self._lookup(indicator, context, settings)

    @abstractmethod
    async def _lookup(
        self,
        indicator: NormalizedIndicator,
        ctx: ProviderContext,
        settings: Settings,
    ) -> ProviderResult:
        """Perform the provider call. Raise typed errors; never invent verdicts."""

    # -- shared parsing helpers ---------------------------------------------
    @staticmethod
    def parse_json(response) -> dict[str, Any]:  # noqa: ANN001 - httpx.Response
        try:
            payload = response.json()
        except Exception as exc:  # noqa: BLE001
            raise ProviderResponseError("provider returned a non-JSON body") from exc
        if not isinstance(payload, dict):
            raise ProviderResponseError("provider returned a non-object JSON body")
        return payload


__all__ = ["ProviderContext", "ThreatIntelProvider", "clamp_score"]
