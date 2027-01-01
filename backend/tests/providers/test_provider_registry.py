"""Registry surface tests: status/listing, configuration gate, selection, errors."""

from __future__ import annotations

import httpx
import pytest
from providers_test_helpers import json_response

from intelligence.registry import PROVIDER_ORDER

URL = "http://example.com/login"

EXPECTED_ORDER = [
    "virustotal",
    "urlhaus",
    "phishtank",
    "google_web_risk",
    "abuseipdb",
    "openphish",
    "rdap",
    "dns",
]

REQUIRES_CREDENTIALS = {
    "virustotal": True,
    "urlhaus": False,
    "phishtank": True,
    "google_web_risk": True,
    "abuseipdb": True,
    "openphish": False,
    "rdap": False,
    "dns": False,
}

SUPPORTED_TYPES = {
    "virustotal": ["url", "domain", "ip", "file_hash"],
    "urlhaus": ["url", "domain"],
    "phishtank": ["url"],
    "google_web_risk": ["url"],
    "abuseipdb": ["ip"],
    "openphish": ["url", "domain"],
    "rdap": ["domain"],
    "dns": ["domain"],
}

ALL_ENABLED_ENV = {
    "VIRUSTOTAL_ENABLED": "true",
    "VIRUSTOTAL_API_KEY": "vt-key",
    "URLHAUS_ENABLED": "true",
    "PHISHTANK_ENABLED": "true",
    "PHISHTANK_APP_KEY": "pt-key",
    "GOOGLE_WEB_RISK_ENABLED": "true",
    "GOOGLE_WEB_RISK_API_KEY": "gwr-key",
    "ABUSEIPDB_ENABLED": "true",
    "ABUSEIPDB_API_KEY": "abuse-key",
    "OPENPHISH_ENABLED": "true",
    "RDAP_ENABLED": "true",
    "DNS_ENABLED": "true",
}


def _fail_handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
    raise AssertionError(f"network call attempted: {request.method} {request.url}")


async def test_default_configuration_disables_every_provider(make_registry, request_log) -> None:
    registry = make_registry(env={}, handler=_fail_handler)
    assert list(PROVIDER_ORDER) == EXPECTED_ORDER

    listed = registry.list_providers()
    assert [entry["key"] for entry in listed] == EXPECTED_ORDER
    for entry in listed:
        key = entry["key"]
        assert entry["enabled"] is False
        assert entry["configured"] is False
        assert entry["status"] == "disabled"
        assert entry["license_status"] == "review_required"
        assert entry["license_notes"]  # every adapter documents its outstanding review
        assert entry["requires_credentials"] is REQUIRES_CREDENTIALS[key]
        assert entry["supported_types"] == SUPPORTED_TYPES[key]
        assert 0.0 < entry["reliability_hint"] <= 1.0
        assert entry["provider_version"] == "1.0.0"
        assert entry["circuit_state"] == "closed"
        # status payloads never carry secret material
        assert "api_key" not in entry and "secret" not in entry

    results = await registry.lookup("url", URL)
    assert [r.provider_key for r in results] == ["virustotal", "urlhaus", "phishtank", "google_web_risk", "openphish"]
    for result in results:
        assert result.verdict == "not_configured"
        assert result.error_code == "not_configured"
        assert result.score is None
        assert result.cached is False
        assert result.details["enabled"] is False
        assert result.details["missing_credentials"] == []
    assert request_log.count == 0  # disabled providers never touch the network

    for key in EXPECTED_ORDER:
        single = await registry.lookup_one(key, "domain", "example.com")
        assert single.verdict == "not_configured"
        assert single.provider_key == key
    assert request_log.count == 0


async def test_global_kill_switch_overrides_enabled_flags(make_registry, request_log) -> None:
    registry = make_registry(env={**ALL_ENABLED_ENV, "TI_ENABLED": "false"}, handler=_fail_handler)
    for entry in registry.list_providers():
        assert entry["enabled"] is False
        assert entry["configured"] is False
        assert entry["status"] == "disabled"

    results = await registry.lookup("url", URL)
    assert {r.verdict for r in results} == {"not_configured"}
    assert all("TI_ENABLED" in r.summary for r in results)
    assert request_log.count == 0


async def test_enabled_provider_without_credentials_reports_not_configured(
    make_registry, request_log
) -> None:
    env = {"VIRUSTOTAL_ENABLED": "true", "TI_CACHE_ENABLED": "true"}
    registry = make_registry(env=env, handler=_fail_handler)

    status = registry.status("virustotal")
    assert status.enabled is True
    assert status.configured is False
    assert status.status == "not_configured"
    assert status.missing_credentials == ["VIRUSTOTAL_API_KEY"]

    result = await registry.lookup_one("virustotal", "url", URL)
    assert result.verdict == "not_configured"
    assert result.error_code == "not_configured"
    assert result.score is None
    assert result.details["enabled"] is True
    assert result.details["missing_credentials"] == ["VIRUSTOTAL_API_KEY"]
    assert "VIRUSTOTAL_API_KEY" in result.summary
    assert "not_configured" in result.summary or "missing credentials" in result.summary
    assert registry.status("virustotal").circuit_state == "closed"

    # A second call still returns not_configured: failures are never cached or sanitized to clean.
    again = await registry.lookup_one("virustotal", "url", URL)
    assert again.verdict == "not_configured" and again.cached is False
    assert request_log.count == 0


async def test_configured_status_and_credential_flags(make_registry) -> None:
    registry = make_registry(env=ALL_ENABLED_ENV, handler=_fail_handler)
    for entry in registry.list_providers():
        assert entry["enabled"] is True, entry["key"]
        assert entry["configured"] is True, entry["key"]
        assert entry["status"] == "configured"
        assert entry["missing_credentials"] == []

    # openphish / rdap / dns / urlhaus legitimately run without credentials
    bare = make_registry(
        env={
            "URLHAUS_ENABLED": "true",
            "OPENPHISH_ENABLED": "true",
            "RDAP_ENABLED": "true",
            "DNS_ENABLED": "true",
        },
        handler=_fail_handler,
    )
    for key in ("urlhaus", "openphish", "rdap", "dns"):
        assert bare.status(key).configured is True


async def test_lookup_selects_only_supporting_providers(make_registry, request_log) -> None:
    registry = make_registry(env={"URLHAUS_ENABLED": "true"}, handler=_fail_handler)

    ip_results = await registry.lookup("ip", "8.8.8.8")
    assert [r.provider_key for r in ip_results] == ["virustotal", "abuseipdb"]
    assert all(r.verdict == "not_configured" for r in ip_results)

    domain_results = await registry.lookup("domain", "example.com")
    assert [r.provider_key for r in domain_results] == ["virustotal", "urlhaus", "openphish", "rdap", "dns"]
    by_key = {r.provider_key: r for r in domain_results}
    # URLhaus is enabled (no credentials required) -> real lookup happens (and fails here because
    # the fake handler raises, which the registry must convert to a typed error, never "clean").
    assert by_key["urlhaus"].verdict == "error"

    # No provider supports email/phone/upi indicators yet: empty coverage, not a fake "clean".
    assert await registry.lookup("email", "alice@example.com") == []
    assert await registry.lookup("phone", "9876543210") == []
    assert await registry.lookup("upi", "alice@okhdfcbank") == []

    # Explicit provider_keys restricts the lookup and alias types are canonicalized.
    explicit = await registry.lookup("sha256", "A" * 64, provider_keys=["virustotal"])
    assert [r.provider_key for r in explicit] == ["virustotal"]
    assert explicit[0].indicator_type == "file_hash"
    assert explicit[0].verdict == "not_configured"

    # Deduplicated provider keys.
    deduped = await registry.lookup("ip", "8.8.8.8", provider_keys=["abuseipdb", "abuseipdb"])
    assert len(deduped) == 1 and deduped[0].provider_key == "abuseipdb"


async def test_unsupported_indicator_type_is_an_error_not_clean(make_registry, request_log) -> None:
    registry = make_registry(env={"URLHAUS_ENABLED": "true"}, handler=_fail_handler)
    result = await registry.lookup_one("urlhaus", "ip", "8.8.8.8")
    assert result.verdict == "error"
    assert result.error_code == "unsupported_indicator_type"
    assert result.score is None
    assert result.details["supported_types"] == ["url", "domain"]
    assert result.cached is False
    # The unsupported lookup is rejected locally, before any network call.
    assert request_log.count == 0


async def test_invalid_indicators_and_unknown_providers_raise(make_registry) -> None:
    registry = make_registry(env={}, handler=_fail_handler)
    with pytest.raises(ValueError):
        await registry.lookup("url", "javascript:alert(1)")
    with pytest.raises(ValueError):
        await registry.lookup("url", "http://user:pass@example.com/")
    with pytest.raises(ValueError):
        await registry.lookup("not_a_type", "value")
    with pytest.raises(ValueError):
        await registry.lookup("ip", "999.999.999.999")
    with pytest.raises(KeyError):
        await registry.lookup("url", URL, provider_keys=["virustotal", "nonexistent"])
    with pytest.raises(KeyError):
        registry.get_provider("nonexistent")


async def test_providers_are_isolated_from_each_others_failures(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        if request.url.path == "/v1/url/":
            return json_response({"query_status": "no_results"})
        return json_response({"error": {"code": "InternalError"}}, status_code=500)

    registry = make_registry(
        env={
            "VIRUSTOTAL_ENABLED": "true",
            "VIRUSTOTAL_API_KEY": "vt-key",
            "URLHAUS_ENABLED": "true",
            "TI_MAX_RETRIES": "0",
        },
        handler=handler,
    )
    results = await registry.lookup(
        "url", URL, provider_keys=["virustotal", "urlhaus", "phishtank", "openphish"]
    )
    by_key = {r.provider_key: r for r in results}
    assert by_key["virustotal"].verdict == "error"
    assert by_key["virustotal"].error_code == "upstream_5xx"
    assert by_key["urlhaus"].verdict == "clean"
    assert by_key["phishtank"].verdict == "not_configured"
    assert by_key["openphish"].verdict == "not_configured"
    assert request_log.count == 2


def test_provider_metadata_matches_contract() -> None:
    from intelligence.providers import PROVIDER_CLASSES, PROVIDER_ORDER

    assert list(PROVIDER_ORDER) == EXPECTED_ORDER
    assert list(PROVIDER_CLASSES) == EXPECTED_ORDER
    for key, cls in PROVIDER_CLASSES.items():
        assert cls.key == key
        assert cls.display_name
        assert cls.license_status == "review_required"
        assert cls.license_notes
        assert cls.supported_types == tuple(SUPPORTED_TYPES[key])
        assert cls.requires_credentials is REQUIRES_CREDENTIALS[key]
        assert cls.enabled_env == f"{key.upper()}_ENABLED"
        assert 0.0 < cls.reliability_hint <= 1.0
        assert cls.provider_version
        if cls.requires_credentials:
            assert cls.required_env or cls.secret_env


async def test_module_level_registry_singleton(monkeypatch) -> None:
    import intelligence.registry as registry_module

    for key in EXPECTED_ORDER:
        monkeypatch.setenv(f"{key.upper()}_ENABLED", "false")
    monkeypatch.setenv("TI_ENABLED", "true")
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("TI_REDIS_ENABLED", "false")
    monkeypatch.setenv("TI_CACHE_ENABLED", "false")

    registry_module.reset_registry()
    try:
        first = registry_module.get_registry()
        assert registry_module.get_registry() is first
        listed = registry_module.list_providers()
        assert [entry["key"] for entry in listed] == EXPECTED_ORDER
        status = registry_module.status("urlhaus")
        assert status.key == "urlhaus" and status.status == "disabled"

        results = await registry_module.lookup("url", URL)
        assert all(r.verdict == "not_configured" for r in results)
        assert [r.provider_key for r in results] == [
            "virustotal",
            "urlhaus",
            "phishtank",
            "google_web_risk",
            "openphish",
        ]
    finally:
        registry_module.reset_registry()
        assert registry_module.get_registry() is not first
        registry_module.reset_registry()
    assert registry_module._registry is None
