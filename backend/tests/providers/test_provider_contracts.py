"""Contract tests for schemas.intelligence: ProviderResult and indicator normalization."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from schemas.intelligence import (
    ProviderResult,
    ProviderStatus,
    canonical_indicator_type,
    file_hash_algorithm,
    normalize_domain,
    normalize_email,
    normalize_file_hash,
    normalize_indicator,
    normalize_ip,
    normalize_phone,
    normalize_upi,
    normalize_url,
    utcnow,
)


def make_result(**overrides) -> ProviderResult:
    base = dict(
        provider_key="virustotal",
        provider_version="1.0.0",
        indicator_type="url",
        verdict="malicious",
        score=90.0,
        reliability_hint=0.85,
        summary="5 engines flag this URL.",
    )
    base.update(overrides)
    return ProviderResult(**base)


def test_provider_result_accepts_contract_fields_and_defaults() -> None:
    result = make_result(
        details={"stats": {"malicious": 5}},
        source_url="https://www.virustotal.com/gui/url/abc",
        source_reported_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        raw_ref="raw/vt/1.json",
        rate_limit={"remaining": 3},
        error_code=None,
    )
    assert result.provider_key == "virustotal"
    assert result.cached is False
    assert result.fetched_at.tzinfo is not None
    # round-trips through JSON (used by the cache)
    restored = ProviderResult.model_validate_json(result.model_dump_json())
    assert restored == result


@pytest.mark.parametrize(
    "verdict",
    ["malicious", "suspicious", "clean", "unknown", "not_configured", "error", "rate_limited"],
)
def test_all_contract_verdicts_are_valid(verdict: str) -> None:
    assert make_result(verdict=verdict).verdict == verdict


def test_unknown_verdict_and_extra_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        make_result(verdict="probably_clean")
    with pytest.raises(ValidationError):
        make_result(unexpected_field="x")
    with pytest.raises(ValidationError):
        make_result(score=101.0)
    with pytest.raises(ValidationError):
        make_result(reliability_hint=1.5)
    with pytest.raises(ValidationError):
        make_result(details="not-a-dict")


def test_failure_helpers_distinguish_failures_from_successes() -> None:
    for verdict in ("not_configured", "error", "rate_limited"):
        result = make_result(verdict=verdict, score=None)
        assert result.is_failure is True
        assert result.is_success is False
    for verdict in ("malicious", "suspicious", "clean", "unknown"):
        assert make_result(verdict=verdict).is_success is True


def test_provider_status_model_forbids_unknown_fields() -> None:
    status = ProviderStatus(
        key="virustotal",
        display_name="VirusTotal",
        provider_version="1.0.0",
        enabled=False,
        configured=False,
        status="disabled",
        supported_types=["url", "domain", "ip", "file_hash"],
        requires_credentials=True,
        license_status="review_required",
        reliability_hint=0.85,
    )
    assert status.missing_credentials == []
    with pytest.raises(ValidationError):
        ProviderStatus(**{**status.model_dump(), "api_key": "leak"})


# ---------------------------------------------------------------------------
# URL normalization
# ---------------------------------------------------------------------------


def test_url_normalization_refangs_and_canonicalizes() -> None:
    assert normalize_url("HXXPS://Evil[.]Example:443/Login#frag") == "https://evil.example/Login"
    assert normalize_url("hxxp://bad[.]com") == "http://bad.com/"
    assert normalize_url("http://example.com") == "http://example.com/"
    assert normalize_url("example.com/path?q=1") == "http://example.com/path?q=1"
    assert normalize_url("http://example.com:80/a") == "http://example.com/a"
    assert normalize_url("http://example.com:8080/a") == "http://example.com:8080/a"
    assert normalize_url("https://example.com:8443/a") == "https://example.com:8443/a"


def test_url_normalization_encodes_idn_hosts() -> None:
    assert normalize_url("https://bücher.example/x") == "https://xn--bcher-kva.example/x"


def test_url_normalization_rejects_userinfo_and_bad_inputs() -> None:
    for bad in (
        "http://user:pass@example.com/",
        "http://example.com@evil.example/",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "http://exa mple.com/",
        "http://example.com\\@evil.example/",
        "",
        "http://example.com/" + "a" * 9000,
        "http://-bad.example/",
        "http://" + "a" * 64 + ".example/",
    ):
        with pytest.raises(ValueError):
            normalize_url(bad)


def test_url_normalization_ipv6_literals() -> None:
    assert normalize_url("http://[2606:2800:220:1:248:1893:25c8:1946]/x") == (
        "http://[2606:2800:220:1:248:1893:25c8:1946]/x"
    )
    # IPv4-mapped IPv6 collapses to the IPv4 literal
    assert normalize_url("http://[::ffff:192.0.2.1]/x") == "http://192.0.2.1/x"


# ---------------------------------------------------------------------------
# Domain / IP / hash / email / phone / UPI normalization
# ---------------------------------------------------------------------------


def test_domain_normalization() -> None:
    assert normalize_domain("HTTPS://Evil[.]Example/path?x=1") == "evil.example"
    assert normalize_domain("bücher.example") == "xn--bcher-kva.example"
    assert normalize_domain("example.com:8080") == "example.com"
    assert normalize_domain("example.com.") == "example.com"
    for bad in ("localhost", "127.0.0.1", "[::1]", "user@example.com", "exa mple.com", "a..b.com", ""):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_ip_normalization() -> None:
    assert normalize_ip(" 8.8.8.8 ") == "8.8.8.8"
    assert normalize_ip("2001:4860:4860::8888") == "2001:4860:4860::8888"
    assert normalize_ip("::ffff:8.8.8.8") == "8.8.8.8"
    for bad in ("999.1.1.1", "example.com", "fe80::1%eth0", ""):
        with pytest.raises(ValueError):
            normalize_ip(bad)


def test_file_hash_normalization_and_algorithm() -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert normalize_file_hash(md5.upper()) == md5
    assert normalize_file_hash(":".join([sha1[i : i + 2] for i in range(0, 40, 2)])) == sha1
    assert file_hash_algorithm(md5) == "md5"
    assert file_hash_algorithm(sha1) == "sha1"
    assert file_hash_algorithm(sha256) == "sha256"
    for bad in ("abc", "z" * 64, "a" * 63, ""):
        with pytest.raises(ValueError):
            normalize_file_hash(bad)


def test_email_normalization() -> None:
    assert normalize_email("MAILTO:Alice@Example[.]COM?subject=hi") == "alice@example.com"
    assert normalize_email("bob@bücher.example") == "bob@xn--bcher-kva.example"
    for bad in ("alice", "a@@example.com", "a b@example.com", ".a@example.com", "a..b@example.com", ""):
        with pytest.raises(ValueError):
            normalize_email(bad)


def test_phone_normalization() -> None:
    assert normalize_phone("+91 98765 43210") == "+919876543210"
    assert normalize_phone("9876543210") == "+919876543210"
    assert normalize_phone("09876543210") == "+919876543210"
    assert normalize_phone("919876543210") == "+919876543210"
    assert normalize_phone("0091-98765-43210") == "+919876543210"
    assert normalize_phone("tel:+14155552671") == "+14155552671"
    assert normalize_phone("4155552671") == "4155552671"  # no invented country code
    for bad in ("12345", "call me", "+1234567890123456", ""):
        with pytest.raises(ValueError):
            normalize_phone(bad)


def test_upi_normalization() -> None:
    assert normalize_upi("Alice@OKHDFCBANK") == "alice@okhdfcbank"
    assert normalize_upi("upi://pay?pa=merchant@upi&pn=Shop&am=10") == "merchant@upi"
    for bad in ("upi://pay?pn=Shop", "alice", "alice@", "@bank", "a b@bank", "upi://pay?pa=a", ""):
        with pytest.raises(ValueError):
            normalize_upi(bad)


def test_canonical_indicator_type_aliases() -> None:
    assert canonical_indicator_type("EMAIL_ADDRESS") == "email"
    assert canonical_indicator_type("phone-number") == "phone"
    assert canonical_indicator_type("SHA256") == "file_hash"
    assert canonical_indicator_type("hostname") == "domain"
    with pytest.raises(ValueError):
        canonical_indicator_type("mac")


def test_normalize_indicator_returns_frozen_model() -> None:
    indicator = normalize_indicator("URL", "HXXP://Evil[.]example/a")
    assert indicator.indicator_type == "url"
    assert indicator.normalized == "http://evil.example/a"
    assert indicator.value == "HXXP://Evil[.]example/a"
    with pytest.raises(ValidationError):
        indicator.normalized = "x"  # type: ignore[misc]
    with pytest.raises(ValueError):
        normalize_indicator("url", "   ")


def test_utcnow_is_timezone_aware() -> None:
    now = utcnow()
    assert now.tzinfo is not None
    assert now.utcoffset().total_seconds() == 0
