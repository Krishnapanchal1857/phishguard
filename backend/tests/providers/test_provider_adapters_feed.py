"""Adapter tests for OpenPhish (feed), RDAP (bootstrap) and DNS (fake resolver)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from providers_test_helpers import json_response, text_response

OPENPHISH_ENV = {"OPENPHISH_ENABLED": "true"}
RDAP_ENV = {"RDAP_ENABLED": "true"}
DNS_ENV = {"DNS_ENABLED": "true"}

FEED_TEXT = (
    "# OpenPhish feed snapshot\n"
    "http://phish.example/login\n"
    "https://evil.example/verify?id=1\n"
    "\n"
    "not a url\n"
)


# ---------------------------------------------------------------------------
# OpenPhish
# ---------------------------------------------------------------------------


async def test_openphish_feed_membership_url_and_domain(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.method == "GET"
        assert str(request.url) == "https://openphish.com/feed.txt"
        assert "authorization" not in request.headers
        return text_response(FEED_TEXT)

    registry = make_registry(env=OPENPHISH_ENV, handler=handler)

    url_hit = await registry.lookup_one("openphish", "url", "HTTP://Phish.example:80/login#x")
    assert url_hit.verdict == "malicious"
    assert url_hit.score == 95.0
    assert url_hit.details["match"] is True
    assert url_hit.details["matched_entry"] == "http://phish.example/login"
    assert url_hit.details["feed_size"] == 2
    assert url_hit.details["membership_only"] is True
    assert url_hit.source_reported_at is not None
    assert url_hit.expires_at is not None and url_hit.expires_at > url_hit.source_reported_at

    url_miss = await registry.lookup_one("openphish", "url", "http://phish.example/other")
    assert url_miss.verdict == "clean"
    assert url_miss.score == 0.0
    assert url_miss.details["match"] is False
    assert url_miss.reliability_hint == 0.6

    domain_hit = await registry.lookup_one("openphish", "domain", "EVIL.example")
    assert domain_hit.verdict == "malicious"
    assert domain_hit.score == 90.0
    assert domain_hit.details["matched_entry"] == "evil.example"

    # A subdomain of a feed host matches the host entry (suffix match).
    sub_hit = await registry.lookup_one("openphish", "domain", "login.evil.example")
    assert sub_hit.verdict == "malicious"
    assert sub_hit.details["matched_entry"] == "evil.example"

    # A lookalike suffix (not a label boundary) must not match.
    lookalike = await registry.lookup_one("openphish", "domain", "notevil.example")
    assert lookalike.verdict == "clean"

    # The feed was downloaded once and served from adapter memory for every lookup.
    assert request_log.count == 1


async def test_openphish_api_key_header_and_unusable_feeds(make_registry, request_log) -> None:
    def keyed(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        assert request.headers["authorization"] == "Bearer op-key"
        return text_response("https://evil.example/verify\n")

    registry = make_registry(
        env={**OPENPHISH_ENV, "OPENPHISH_API_KEY": "op-key"},
        handler=keyed,
    )
    hit = await registry.lookup_one("openphish", "url", "https://evil.example/verify")
    assert hit.verdict == "malicious"
    assert "op-key" not in hit.model_dump_json()

    def markup(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return text_response("<html><body>Login required</body></html>", content_type="text/html")

    markup_registry = make_registry(env=OPENPHISH_ENV, handler=markup)
    failed = await markup_registry.lookup_one("openphish", "url", "http://phish.example/login")
    assert failed.verdict == "error"
    assert failed.error_code == "invalid_feed"

    def empty(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return text_response("not a url\n# only comments\n")

    empty_registry = make_registry(env=OPENPHISH_ENV, handler=empty)
    empty_result = await empty_registry.lookup_one("openphish", "url", "http://phish.example/login")
    assert empty_result.verdict == "error"
    assert empty_result.error_code == "empty_feed"


async def test_openphish_custom_feed_url_rejects_non_http(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("must not call network")

    registry = make_registry(
        env={**OPENPHISH_ENV, "OPENPHISH_FEED_URL": "file:///etc/passwd"},
        handler=handler,
    )
    result = await registry.lookup_one("openphish", "url", "http://phish.example/login")
    assert result.verdict == "error"
    assert result.error_code == "invalid_configuration"
    assert request_log.count == 0


# ---------------------------------------------------------------------------
# RDAP
# ---------------------------------------------------------------------------

BOOTSTRAP = {
    "services": [
        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
        [["org"], ["http://rdap.publicinterestregistry.org/rdap/"]],
        [["bad"], []],
    ]
}

RDAP_RECORD = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "status": ["client delete prohibited", "client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:38Z"},
        {"eventAction": "registration", "eventDate": "2099-01-01T00:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "handle": "376",
            "vcardArray": [
                "vcard",
                [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"],
                ],
            ],
        },
        {
            "roles": ["registrant"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Should Not Be Listed As Registrar"]]],
        },
    ],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET."}, {"ldhName": "B.IANA-SERVERS.NET."}],
    "secureDNS": {"delegationSigned": True},
}


async def test_rdap_domain_record_is_informational_unknown(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        url = str(request.url)
        if url == "https://data.iana.org/rdap/dns.json":
            return json_response(BOOTSTRAP)
        if url == "https://rdap.verisign.com/com/v1/domain/example.com":
            assert "application/rdap+json" in request.headers["accept"]
            return json_response(RDAP_RECORD)
        if url == "http://rdap.publicinterestregistry.org/rdap/domain/example.org":
            return json_response({"errorCode": 404}, status_code=404)
        raise AssertionError(f"unexpected RDAP request {url}")

    registry = make_registry(env=RDAP_ENV, handler=handler)

    result = await registry.lookup_one("rdap", "domain", "Example.COM")
    assert result.verdict == "unknown"
    assert result.score is None
    assert result.error_code is None
    assert result.reliability_hint == 0.95
    details = result.details
    assert details["found"] is True
    assert details["is_verdict_provider"] is False
    assert details["registrar"] == "RESERVED-Internet Assigned Numbers Authority"
    assert details["registrars"] == ["RESERVED-Internet Assigned Numbers Authority"]
    assert details["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert details["secure_dns_delegated"] is True
    assert details["statuses"] == ["client delete prohibited", "client transfer prohibited"]
    assert details["events"]["registration"] == "1995-08-14T04:00:00+00:00"
    assert details["events"]["expiration"] == "2030-08-13T04:00:00+00:00"
    assert isinstance(details["domain_age_days"], int) and details["domain_age_days"] > 365 * 20
    assert result.summary.startswith("RDAP: registered 1995-08-14 via RESERVED-Internet")
    assert result.source_url == "https://rdap.verisign.com/com/v1/domain/example.com"

    not_found = await registry.lookup_one("rdap", "domain", "example.org")
    assert not_found.verdict == "unknown"
    assert not_found.details["found"] is False
    assert not_found.details["http_status"] == 404
    assert not_found.source_url == "http://rdap.publicinterestregistry.org/rdap/domain/example.org"

    missing_tld = await registry.lookup_one("rdap", "domain", "example.xyz")
    assert missing_tld.verdict == "unknown"
    assert missing_tld.details["bootstrap_missing"] is True
    assert missing_tld.details["found"] is False

    # bootstrap once, then only the two registry lookups
    assert request_log.count == 3


async def test_rdap_custom_bootstrap_url_and_minimal_record(make_registry, request_log) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        if str(request.url) == "https://bootstrap.example/dns.json":
            return json_response({"services": [[["test"], ["https://rdap.test.example/"]]]})
        if str(request.url) == "https://rdap.test.example/domain/example.test":
            return json_response({"ldhName": "example.test", "nameservers": []})
        raise AssertionError(f"unexpected RDAP request {request.url}")

    registry = make_registry(
        env={**RDAP_ENV, "RDAP_BOOTSTRAP_URL": "https://bootstrap.example/dns.json"},
        handler=handler,
    )
    result = await registry.lookup_one("rdap", "domain", "example.test")
    assert result.verdict == "unknown"
    assert result.details["found"] is True
    assert result.details["registrar"] is None
    assert result.details["domain_age_days"] is None
    assert result.details["events"] == {}
    assert result.summary == "RDAP registration record retrieved."
    assert result.source_url == "https://rdap.test.example/domain/example.test"
    assert request_log.count == 2

    # A bootstrap whose only service has no usable URL is a typed error, not "unknown/clean".
    def broken_bootstrap(request: httpx.Request) -> httpx.Response:
        request_log.record(request)
        return json_response({"services": [[["test"], []]]})

    broken = make_registry(env=RDAP_ENV, handler=broken_bootstrap)
    failed = await broken.lookup_one("rdap", "domain", "example.test")
    assert failed.verdict == "error"
    assert failed.error_code == "invalid_response"


def test_parse_bootstrap_services_validation() -> None:
    from intelligence.errors import ProviderResponseError
    from intelligence.providers.rdap import parse_bootstrap_services

    entries = parse_bootstrap_services(
        {"services": [[["com", ".NET"], ["https://rdap.example/com/", "http://ignored.example"]], "junk"]}
    )
    assert entries == {"com": "https://rdap.example/com", "net": "https://rdap.example/com"}
    with pytest.raises(ProviderResponseError):
        parse_bootstrap_services({})
    with pytest.raises(ProviderResponseError):
        parse_bootstrap_services({"services": [[["com"], ["ftp://not-http"]]]})


# ---------------------------------------------------------------------------
# DNS (fake resolver; no dnspython network calls)
# ---------------------------------------------------------------------------


def _exc_class(name: str) -> type[Exception]:
    return type(name, (Exception,), {})


NXDOMAIN = _exc_class("NXDOMAIN")
NoAnswer = _exc_class("NoAnswer")
LifetimeTimeout = _exc_class("LifetimeTimeout")
NoNameservers = _exc_class("NoNameservers")
BadResponse = _exc_class("BadResponse")


class FakeRdata:
    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text


class FakeResolver:
    def __init__(self, records: dict[tuple[str, str], Any]) -> None:
        self.records = records
        self.calls: list[tuple[str, str]] = []

    async def resolve(self, name: str, rdtype: str, lifetime: float | None = None):
        self.calls.append((name, rdtype))
        value = self.records.get((name, rdtype))
        if value is None:
            raise NXDOMAIN()
        if isinstance(value, type) and issubclass(value, Exception):
            raise value()
        if isinstance(value, Exception):
            raise value
        return [FakeRdata(item) for item in value]


async def test_dns_provider_collects_records_spf_dmarc(make_registry) -> None:
    resolver = FakeResolver(
        {
            ("example.com", "A"): ["93.184.216.34", "93.184.216.35"],
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
            ("example.com", "MX"): ["20 mx2.example.com", "10 mx1.example.com"],
            ("example.com", "NS"): ["a.iana-servers.net", "b.iana-servers.net"],
            ("example.com", "TXT"): [
                "v=spf1 include:_spf.example.com -all",
                "\"google-site-verification=abc\"",
            ],
            ("example.com", "CNAME"): NoAnswer,
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        }
    )
    registry = make_registry(env=DNS_ENV, handler=None, resolver_factory=lambda: resolver)

    result = await registry.lookup_one("dns", "domain", "Example.com")

    assert result.verdict == "unknown"
    assert result.score is None
    assert result.error_code is None
    assert result.reliability_hint == 0.9
    details = result.details
    assert details["is_verdict_provider"] is False
    assert details["resolver"] == "injected"
    assert details["nxdomain"] is False
    assert details["query_errors"] == {}
    assert details["records"]["A"] == ["93.184.216.34", "93.184.216.35"]
    assert details["records"]["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert details["records"]["MX"] == ["10 mx1.example.com", "20 mx2.example.com"]
    assert details["records"]["NS"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert details["records"]["CNAME"] == []
    assert any(value.startswith("v=spf1") for value in details["records"]["TXT"])
    assert details["spf"] == ["v=spf1 include:_spf.example.com -all"]
    assert details["dmarc"] == ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
    assert "A=2" in result.summary and "SPF=yes" in result.summary and "DMARC=yes" in result.summary
    assert ("_dmarc.example.com", "TXT") in resolver.calls
    assert len(resolver.calls) == 7


async def test_dns_nxdomain_and_partial_errors(make_registry) -> None:
    nx = FakeResolver({})
    nx_registry = make_registry(env=DNS_ENV, resolver_factory=lambda: nx)
    missing = await nx_registry.lookup_one("dns", "domain", "does-not-exist.example")
    assert missing.verdict == "unknown"
    assert missing.details["nxdomain"] is True
    assert "NXDOMAIN" in missing.summary
    assert missing.details["query_errors"] == {}

    partial = FakeResolver(
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): NoAnswer,
            ("example.com", "MX"): NoNameservers,
            ("example.com", "NS"): ["a.iana-servers.net"],
            ("example.com", "TXT"): BadResponse,
        }
    )
    partial_registry = make_registry(env=DNS_ENV, resolver_factory=lambda: partial)
    result = await partial_registry.lookup_one("dns", "domain", "example.com")
    assert result.verdict == "unknown"
    assert result.error_code is None
    assert result.details["nxdomain"] is False
    assert result.details["records"]["A"] == ["93.184.216.34"]
    assert result.details["records"]["NS"] == ["a.iana-servers.net"]
    assert result.details["query_errors"] == {
        "root:MX": "upstream_5xx",
        "root:TXT": "invalid_response",
    }


async def test_dns_all_queries_failing_is_an_error_not_unknown(make_registry, sleep_recorder) -> None:
    failing = FakeResolver({("example.com", "A"): LifetimeTimeout})
    registry = make_registry(
        env={**DNS_ENV, "TI_MAX_RETRIES": "0"},
        resolver_factory=lambda: failing,
    )
    result = await registry.lookup_one("dns", "domain", "example.com")
    assert result.verdict == "error"
    assert result.error_code == "timeout"
    assert result.score is None
    assert result.details["attempts"] == 1
    assert registry.status("dns").circuit_state == "closed"  # threshold is 5 by default
    assert sleep_recorder.calls == []
