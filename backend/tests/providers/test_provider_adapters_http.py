"""Adapter mapping tests for the HTTP API providers (all HTTP is mocked)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

import httpx
from providers_test_helpers import json_response

VT_ENV = {"VIRUSTOTAL_ENABLED": "true", "VIRUSTOTAL_API_KEY": "vt-secret"}
URLHAUS_ENV = {"URLHAUS_ENABLED": "true"}
PHISHTANK_ENV = {"PHISHTANK_ENABLED": "true", "PHISHTANK_APP_KEY": "pt-app-key"}
GWR_ENV = {"GOOGLE_WEB_RISK_ENABLED": "true", "GOOGLE_WEB_RISK_API_KEY": "gwr-api-key"}
ABUSE_ENV = {"ABUSEIPDB_ENABLED": "true", "ABUSEIPDB_API_KEY": "abuse-secret"}

URL = "http://example.com/login"
URL_ID = base64.urlsafe_b64encode(URL.encode("utf-8")).decode("ascii").rstrip("=")
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------


async def test_virustotal_url_malicious_mapping(make_registry, request_log) -> None:
    payload = {
        "data": {
            "id": URL_ID,
            "type": "url",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 5,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 4,
                    "timeout": 0,
                },
                "last_analysis_date": 1_700_000_000,
                "last_modification_date": 1_700_000_100,
                "reputation": -10,
                "tags": ["phishing", "x" * 200],
            },
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.method == "GET"
        assert request.headers["x-apikey"] == "vt-secret"
        assert request.url.path == f"/api/v3/urls/{URL_ID}"
        return json_response(payload)

    registry = make_registry(env=VT_ENV, handler=handler)
    result = await registry.lookup_one("virustotal", "url", "HTTP://Example.com:80/login#frag")

    assert result.verdict == "malicious"
    assert result.score == 62.86  # 60 + 40 * 5 / 70
    assert result.provider_key == "virustotal"
    assert result.provider_version == "1.0.0"
    assert result.indicator_type == "url"
    assert result.reliability_hint == 0.85
    assert "5 malicious" in result.summary and "70 engines" in result.summary
    assert result.details["stats"] == {
        "malicious": 5,
        "suspicious": 1,
        "harmless": 60,
        "undetected": 4,
        "timeout": 0,
    }
    assert result.details["engines_total"] == 70
    assert result.details["reputation"] == -10
    assert result.details["tags"] == ["phishing", "x" * 200]
    assert result.source_url == f"https://www.virustotal.com/gui/url/{URL_ID}"
    assert result.source_reported_at == datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    assert result.fetched_at.tzinfo == timezone.utc
    assert result.expires_at is not None and result.expires_at > result.fetched_at
    assert result.error_code is None
    # the raw API key never appears in the result
    assert "vt-secret" not in result.model_dump_json()


async def test_virustotal_domain_ip_hash_mapping_and_errors(make_registry, request_log) -> None:
    clean_domain = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 0}
            }
        }
    }
    suspicious_ip = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 3, "harmless": 50, "undetected": 0}
            }
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        path = request.url.path
        if path == "/api/v3/domains/clean.example":
            return json_response(clean_domain)
        if path == "/api/v3/domains/broken.example":
            return json_response({"data": {"attributes": {}}})
        if path == "/api/v3/ip_addresses/8.8.8.8":
            return json_response(suspicious_ip)
        if path == f"/api/v3/files/{SHA256}":
            return json_response({"error": {"code": "NotFoundError"}}, status_code=404)
        if path == "/api/v3/domains/limited.example":
            return json_response({"error": {"code": "QuotaExceededError"}}, status_code=429)
        raise AssertionError(f"unexpected path {path}")

    registry = make_registry(env=VT_ENV, handler=handler)

    clean = await registry.lookup_one("virustotal", "domain", "Clean.Example")
    assert clean.verdict == "clean" and clean.score == 0.0
    assert clean.details["found"] is True

    broken = await registry.lookup_one("virustotal", "domain", "broken.example")
    assert broken.verdict == "error"
    assert broken.error_code == "invalid_response"
    assert broken.score is None

    suspicious = await registry.lookup_one("virustotal", "ip", "8.8.8.8")
    assert suspicious.verdict == "suspicious"
    assert suspicious.score == 20.0  # 100*3/53 = 5.66 -> floor of suspicious band
    assert suspicious.source_url == "https://www.virustotal.com/gui/ip-address/8.8.8.8"

    missing = await registry.lookup_one("virustotal", "file_hash", SHA256.upper())
    assert missing.verdict == "unknown"
    assert missing.score is None
    assert missing.error_code is None
    assert missing.details["found"] is False
    assert missing.source_url == f"https://www.virustotal.com/gui/file/{SHA256}"

    limited = await registry.lookup_one("virustotal", "domain", "limited.example")
    assert limited.verdict == "rate_limited"
    assert limited.error_code == "rate_limited"


# ---------------------------------------------------------------------------
# URLhaus
# ---------------------------------------------------------------------------


async def test_urlhaus_url_and_host_listings(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.method == "POST"
        assert request.headers["auth-key"] == "uh-auth-key"
        form = parse_qs(request.content.decode("utf-8"))
        if request.url.path == "/v1/url/" and form == {"url": [URL]}:
            return json_response(
                {
                    "query_status": "ok",
                    "urlhaus_id": "12345",
                    "url_status": "online",
                    "threat": "phishing",
                    "tags": ["phishing", None],
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/12345/",
                    "date_added": "2024-01-02 03:04:05 UTC",
                    "blacklists": {"spamhaus_dbl": "not listed", "surbl": "listed"},
                }
            )
        if request.url.path == "/v1/url/" and form == {"url": ["http://clean.example/"]}:
            return json_response({"query_status": "no_results"})
        if request.url.path == "/v1/host/":
            assert form == {"host": ["evil.example"]}
            return json_response(
                {
                    "query_status": "ok",
                    "host": "evil.example",
                    "urls_count": 3,
                    "firstseen": "2024-01-02 03:04:05 UTC",
                    "blacklists": {"surbl": "listed"},
                    "urls": [
                        {
                            "url": "http://evil.example/a",
                            "url_status": "online",
                            "threat": "malware_download",
                            "date_added": "2024-01-02 03:04:05 UTC",
                        },
                        {
                            "url": "http://evil.example/b",
                            "url_status": "offline",
                            "threat": "phishing",
                            "date_added": "2024-01-03 03:04:05 UTC",
                        },
                    ],
                }
            )
        raise AssertionError(f"unexpected request {request.url.path} {form}")

    registry = make_registry(
        env={**URLHAUS_ENV, "URLHAUS_AUTH_KEY": "uh-auth-key"},
        handler=handler,
    )

    url_result = await registry.lookup_one("urlhaus", "url", URL)
    assert url_result.verdict == "malicious"
    assert url_result.score == 95.0
    assert url_result.details["url_status"] == "online"
    assert url_result.details["threat"] == "phishing"
    assert url_result.details["tags"] == ["phishing"]
    assert url_result.details["urlhaus_id"] == "12345"
    assert url_result.details["blacklists"]["surbl"] is True
    assert url_result.details["date_added"] == "2024-01-02T03:04:05+00:00"
    assert url_result.source_url == "https://urlhaus.abuse.ch/url/12345/"
    assert url_result.source_reported_at == datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

    host_result = await registry.lookup_one("urlhaus", "domain", "EVIL.example")
    assert host_result.verdict == "malicious"
    assert host_result.score == 95.0  # online URLs present
    assert host_result.details["urls_count"] == 3
    assert host_result.details["online_urls_count"] == 1
    assert len(host_result.details["sample_urls"]) == 2
    assert host_result.details["sample_urls"][0]["url"] == "http://evil.example/a"
    assert host_result.source_reported_at == datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


async def test_urlhaus_clean_rejected_and_optional_auth_header(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert "auth-key" not in request.headers  # optional key only sent when configured
        form = parse_qs(request.content.decode("utf-8"))
        if form["url"] == ["http://clean.example/"]:
            return json_response({"query_status": "no_results"})
        if form["url"] == ["http://weird.example/"]:
            return json_response({"query_status": "invalid_url"})
        if form["url"] == ["http://broken.example/"]:
            return json_response({"query_status": "ok"})
        raise AssertionError("unexpected url")

    registry = make_registry(env=URLHAUS_ENV, handler=handler)

    clean = await registry.lookup_one("urlhaus", "url", "http://clean.example/")
    assert clean.verdict == "clean"
    assert clean.score == 0.0
    assert clean.details == {"query_status": "no_results", "found": False}

    rejected = await registry.lookup_one("urlhaus", "url", "http://weird.example/")
    assert rejected.verdict == "error"
    assert rejected.error_code == "invalid_indicator"

    broken = await registry.lookup_one("urlhaus", "url", "http://broken.example/")
    assert broken.verdict == "error"
    assert broken.error_code == "invalid_response"


# ---------------------------------------------------------------------------
# PhishTank
# ---------------------------------------------------------------------------


async def test_phishtank_verified_unverified_and_absent(make_registry, request_log) -> None:
    responses: dict[str, dict[str, Any]] = {
        "http://verified.example/": {
            "in_database": True,
            "valid": True,
            "verified": "yes",
            "phish_id": "777",
            "phish_detail_page": "https://phishtank.org/phish_detail.php?phish_id=777",
            "submitted_at": "2024-02-01T10:00:00+00:00",
            "verified_at": "2024-02-01T11:00:00+00:00",
            "target": "Example Bank",
        },
        "http://pending.example/": {"in_database": True, "valid": False, "verified": "no"},
        "http://absent.example/": {"in_database": False, "valid": False, "verified": "no"},
        "http://weird.example/": {"in_database": "maybe"},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.url.path == "/checkurl/"
        form = parse_qs(request.content.decode("utf-8"))
        assert form["format"] == ["json"]
        assert form["app_key"] == ["pt-app-key"]
        return json_response({"results": responses[form["url"][0]]})

    registry = make_registry(env=PHISHTANK_ENV, handler=handler)

    verified = await registry.lookup_one("phishtank", "url", "http://verified.example/")
    assert verified.verdict == "malicious"
    assert verified.score == 95.0
    assert verified.details["phish_id"] == "777"
    assert verified.details["verified_at"] == "2024-02-01T11:00:00+00:00"
    assert verified.details["target"] == "Example Bank"
    assert verified.source_url == "https://phishtank.org/phish_detail.php?phish_id=777"
    assert verified.source_reported_at == datetime(2024, 2, 1, 11, 0, tzinfo=timezone.utc)

    pending = await registry.lookup_one("phishtank", "url", "http://pending.example/")
    assert pending.verdict == "suspicious"
    assert pending.score == 55.0
    assert pending.source_url == "https://phishtank.org/"

    absent = await registry.lookup_one("phishtank", "url", "http://absent.example/")
    assert absent.verdict == "clean"
    assert absent.score == 0.0
    assert absent.details["in_database"] is False

    weird = await registry.lookup_one("phishtank", "url", "http://weird.example/")
    assert weird.verdict == "clean"  # only explicit `in_database: true` counts as a listing
    assert weird.details["in_database"] is False


async def test_phishtank_enabled_without_key_is_not_configured(make_registry, request_log) -> None:
    registry = make_registry(env={"PHISHTANK_ENABLED": "true"})
    result = await registry.lookup_one("phishtank", "url", URL)
    assert result.verdict == "not_configured"
    assert result.error_code == "not_configured"
    assert result.details["missing_credentials"] == ["PHISHTANK_APP_KEY"]
    assert "PHISHTANK_APP_KEY" in result.summary
    assert "pt-app-key" not in result.summary


# ---------------------------------------------------------------------------
# Google Web Risk
# ---------------------------------------------------------------------------


async def test_google_web_risk_match_and_clean(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.url.path == "/v1/uris:search"
        assert request.url.params["key"] == "gwr-api-key"
        params = request.url.params
        assert params.get_list("threatTypes") == ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]
        if params["uri"] == URL:
            return json_response(
                {
                    "threat": {
                        "threatTypes": ["SOCIAL_ENGINEERING"],
                        "expireTime": "2030-01-01T00:00:00Z",
                    }
                }
            )
        return json_response({})

    registry = make_registry(env=GWR_ENV, handler=handler)

    matched = await registry.lookup_one("google_web_risk", "url", URL)
    assert matched.verdict == "malicious"
    assert matched.score == 95.0
    assert matched.details["match"] is True
    assert matched.details["threat_types"] == ["SOCIAL_ENGINEERING"]
    assert matched.details["queried_threat_types"] == ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]
    assert matched.expires_at == datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert "transparencyreport.google.com" in matched.source_url

    clean = await registry.lookup_one("google_web_risk", "url", "http://clean.example/")
    assert clean.verdict == "clean"
    assert clean.score == 0.0
    assert clean.details["match"] is False
    assert clean.details["threat_types"] == []


async def test_google_web_risk_access_token_and_service_account_errors(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert "key" not in request.url.params
        assert request.headers["authorization"] == "Bearer gwr-access-token"
        return json_response({"threat": {"threatTypes": ["MALWARE"], "expireTime": "2030-01-01T00:00:00Z"}})

    registry = make_registry(
        env={"GOOGLE_WEB_RISK_ENABLED": "true", "GOOGLE_WEB_RISK_ACCESS_TOKEN": "gwr-access-token"},
        handler=handler,
    )
    result = await registry.lookup_one("google_web_risk", "url", URL)
    assert result.verdict == "malicious"
    assert result.score == 90.0  # non-social-engineering match

    # Credential path exists but points to a missing file -> typed auth error, no clean.
    missing = make_registry(
        env={
            "GOOGLE_WEB_RISK_ENABLED": "true",
            "GOOGLE_APPLICATION_CREDENTIALS": "C:/definitely/missing/google-credentials.json",
        },
        handler=handler,
    )
    failed = await missing.lookup_one("google_web_risk", "url", URL)
    assert failed.verdict == "error"
    assert failed.error_code == "unauthorized"
    assert failed.details["http_status"] == 401

    # No credential at all -> not_configured before any network call.
    bare = make_registry(env={"GOOGLE_WEB_RISK_ENABLED": "true"})
    unconfigured = await bare.lookup_one("google_web_risk", "url", URL)
    assert unconfigured.verdict == "not_configured"
    assert unconfigured.details["missing_credentials"]
    assert len(request_log.requests) == 1  # only the access-token registry hit the mock


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


async def test_abuseipdb_scores_map_to_verdicts(make_registry, request_log) -> None:
    scores = {
        "203.0.113.10": (100.0, 42, False),
        "203.0.113.20": (50.0, 7, False),
        "203.0.113.30": (5.0, 1, False),
        "203.0.113.40": (10.0, 2, True),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.url.path == "/api/v2/check"
        assert request.headers["key"] == "abuse-secret"
        assert request.url.params["maxAgeInDays"] == "90"
        ip = request.url.params["ipAddress"]
        score, reports, whitelisted = scores[ip]
        return json_response(
            {
                "data": {
                    "ipAddress": ip,
                    "abuseConfidenceScore": score,
                    "totalReports": reports,
                    "numDistinctUsers": reports,
                    "lastReportedAt": "2024-03-04T05:06:07+00:00",
                    "countryCode": "IN",
                    "usageType": "Data Center/Web Hosting/Transit",
                    "isp": "Example ISP",
                    "domain": "example.net",
                    "isWhitelisted": whitelisted,
                    "isPublic": True,
                    "ipVersion": 4,
                    "hostnames": ["host.example.net", "y" * 300],
                }
            }
        )

    registry = make_registry(env=ABUSE_ENV, handler=handler)

    malicious = await registry.lookup_one("abuseipdb", "ip", "203.0.113.10")
    assert malicious.verdict == "malicious"
    assert malicious.score == 100.0
    assert "100/100" in malicious.summary
    assert malicious.details["total_reports"] == 42
    assert malicious.details["country_code"] == "IN"
    assert malicious.details["hostnames"][0] == "host.example.net"
    assert len(malicious.details["hostnames"][1]) <= 512
    assert malicious.source_url == "https://www.abuseipdb.com/check/203.0.113.10"

    suspicious = await registry.lookup_one("abuseipdb", "ip", "203.0.113.20")
    assert suspicious.verdict == "suspicious" and suspicious.score == 50.0

    clean = await registry.lookup_one("abuseipdb", "ip", "203.0.113.30")
    assert clean.verdict == "clean" and clean.score == 5.0

    whitelisted = await registry.lookup_one("abuseipdb", "ip", "203.0.113.40")
    assert whitelisted.verdict == "clean"
    assert "whitelisted" in whitelisted.summary
    assert whitelisted.details["is_whitelisted"] is True
    assert "abuse-secret" not in malicious.model_dump_json()
