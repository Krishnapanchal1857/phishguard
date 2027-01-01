"""Deterministic URL analyzer (docs/02 §7.1). Never fetches or resolves anything."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl

from schemas.detection import DetectionResult, ExtractedIndicator, Finding

from detection import constants as C
from detection.normalization import (
    ParsedURL,
    UnsupportedSchemeError,
    InvalidURLError,
    bounded_excerpt,
    brand_terms_in_text,
    clean_finding,
    dedupe_indicators,
    fold_confusables,
    gap_finding,
    is_official_brand_domain,
    make_indicator,
    parse_url,
    positive_finding,
    strip_control_chars,
    unquote_for_analysis,
)

SOURCE_URL_STRUCTURE = f"{C.SOURCE_RULE}:url_structure"
SOURCE_DOMAIN_INFRA = f"{C.SOURCE_RULE}:domain_infrastructure"
SOURCE_REDIRECT = f"{C.SOURCE_RULE}:redirect_behavior"
SOURCE_BRAND = f"{C.SOURCE_RULE}:brand_similarity"
SOURCE_URL_GAP = "coverage:url_static"

PROFILE_CATEGORIES = ("url_structure", "domain_infrastructure", "redirect_behavior", "brand_similarity")

_CLEAN_META: dict[str, tuple[float, str, str]] = {
    "url_structure": (
        0.78,
        "Local URL structure checks found no risk indicators",
        "Scheme, host, port, length, encoding, subdomain, hyphenation and keyword heuristics were checked locally and no structural risk indicator matched. This is not proof that the URL is safe.",
    ),
    "domain_infrastructure": (
        0.72,
        "No suspicious domain pattern detected",
        "The hostname is not on the suspicious-TLD or shortener lists and is not an IP literal. Registration age, DNS records and TLS certificates were not checked.",
    ),
    "redirect_behavior": (
        0.74,
        "No redirect parameter carrying a destination URL was detected",
        "Query parameters were inspected for open-redirect patterns and none matched. Live redirects were not followed.",
    ),
    "brand_similarity": (
        0.70,
        "No brand-impersonation pattern matched the local brand catalogue",
        "The hostname, path and query were compared against the local brand catalogue with homoglyph folding; no brand was found on an unrelated domain. Absence from the local catalogue is not proof of legitimacy.",
    ),
}

_IP_PRIVATE_SEVERITY = 0.45
_IP_PUBLIC_SEVERITY = 0.40
_UNUSUAL_PORTS = frozenset({21, 22, 23, 25, 53, 110, 143, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 27017})
_HIGH_RISK_TLDS = frozenset({"zip", "mov", "gq", "tk", "ml", "ga", "cf", "top", "click", "cfd", "sbs", "icu", "rest", "cam", "buzz", "loan", "work", "support", "security", "verify"})

_SCRIPT_RANGES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("latin", re.compile(r"[A-Za-z\u00c0-\u024f\u1e00-\u1eff]")),
    ("cyrillic", re.compile(r"[\u0400-\u052f]")),
    ("greek", re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")),
    ("devanagari", re.compile(r"[\u0900-\u097f]")),
    ("arabic", re.compile(r"[\u0600-\u06ff]")),
    ("hebrew", re.compile(r"[\u0590-\u05ff]")),
    ("cjk", re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")),
    ("other", re.compile(r"[\u0700-\u08ff\u0980-\u0dff\u0e00-\u0eff\u1000-\u109f\u10a0-\u10ff\u1200-\u137f]")),
)


def _scripts_in(text: str) -> list[str]:
    found = [name for name, pattern in _SCRIPT_RANGES if pattern.search(text)]
    return sorted(set(found))


def _token_match(terms: tuple[str, ...], text_lower: str) -> list[str]:
    matched: list[str] = []
    for term in terms:
        escaped = re.escape(term.lower()).replace(r"\ ", r"\s+")
        if re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", text_lower):
            matched.append(term)
    return matched


def _find_brands_in_host(parsed: ParsedURL) -> tuple[list[str], bool]:
    """Return (brands found in host incl. subdomains, homoglyph_used)."""
    host = parsed.hostname_unicode
    brands = brand_terms_in_text(host)
    folded = fold_confusables(host)
    homoglyph_used = folded != host
    if homoglyph_used:
        for brand in brand_terms_in_text(folded):
            if brand not in brands:
                brands.append(brand)
    return brands, homoglyph_used


def analyze_url(url: str) -> DetectionResult:
    """Analyze one URL (possibly defanged or scheme-less) without any network access."""
    parsed = parse_url(url)  # raises InvalidURLError / UnsupportedSchemeError (ValueError)

    findings: list[Finding] = []
    positives: dict[str, list[Finding]] = {category: [] for category in PROFILE_CATEGORIES}

    def add(category: str, **kwargs: Any) -> Finding:
        source_map = {
            "url_structure": SOURCE_URL_STRUCTURE,
            "domain_infrastructure": SOURCE_DOMAIN_INFRA,
            "redirect_behavior": SOURCE_REDIRECT,
            "brand_similarity": SOURCE_BRAND,
        }
        finding = positive_finding(category=category, source_name=source_map[category], **kwargs)
        positives[category].append(finding)
        return finding

    host = parsed.hostname_ascii
    host_unicode = parsed.hostname_unicode
    labels = parsed.host_labels
    structural_signals: list[str] = []

    # --- url_structure ------------------------------------------------------
    if parsed.is_ip:
        if parsed.is_private_ip:
            add(
                "url_structure",
                severity=_IP_PRIVATE_SEVERITY,
                reliability=0.95,
                title="URL host is a private, loopback or reserved IP address",
                summary="The URL points directly to a non-public IP literal. This is unusual for legitimate public links and can indicate internal-network or SSRF-style abuse.",
                payload={"check": "ip_literal", "ip_version": parsed.ip_version, "private_or_reserved": True, "host": host},
            )
            structural_signals.append("private_ip")
        else:
            add(
                "url_structure",
                severity=_IP_PUBLIC_SEVERITY,
                reliability=0.92,
                title="URL host is a raw IP address",
                summary="Legitimate services usually use a domain name; raw IP hosts are common in phishing and malware delivery. Not conclusive on its own.",
                payload={"check": "ip_literal", "ip_version": parsed.ip_version, "private_or_reserved": False, "host": host},
            )
            structural_signals.append("public_ip")
    else:
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal") or host.endswith(".home.arpa"):
            add(
                "url_structure",
                severity=0.42,
                reliability=0.92,
                title="URL host is a local or internal-only name",
                summary="The hostname is reserved for local networks. Public links should not target local or internal names; this can indicate an attempt to reach internal services.",
                payload={"check": "local_hostname", "host": host},
            )
            structural_signals.append("local_host")

    if parsed.port_explicit and parsed.port is not None:
        standard = (parsed.scheme == "http" and parsed.port == 80) or (parsed.scheme == "https" and parsed.port == 443)
        if not standard:
            high_risk_port = parsed.port in _UNUSUAL_PORTS
            add(
                "url_structure",
                severity=0.40 if high_risk_port else 0.30,
                reliability=0.85,
                title="URL uses an explicit non-standard port",
                summary=f"The URL specifies port {parsed.port}, which is not the default port for {parsed.scheme}. Non-standard ports are common in temporary phishing infrastructure but also in legitimate admin tools.",
                payload={"check": "nonstandard_port", "port": parsed.port, "scheme": parsed.scheme},
            )
            structural_signals.append("nonstandard_port")

    if parsed.has_userinfo:
        add(
            "url_structure",
            severity=0.55,
            reliability=0.95,
            title="URL contains userinfo (@) that can disguise the real host",
            summary="Text before '@' is not the destination host; browsers send the request to the host after '@'. Brand names or credentials before '@' are a classic URL-obfuscation trick. Credentials were removed from normalized output.",
            payload={
                "check": "userinfo_trick",
                "has_userinfo": True,
                "password_present": parsed.password_present,
                "actual_host": host,
            },
        )
        structural_signals.append("userinfo")

    if not parsed.is_ip:
        host_len = len(host)
        if host_len > 40:
            add(
                "url_structure",
                severity=0.40 if host_len > 60 else 0.30,
                reliability=0.80,
                title="Hostname is unusually long",
                summary=f"The hostname is {host_len} characters long, which is often used to bury brand or trust text inside a long subdomain.",
                payload={"check": "long_hostname", "hostname_length": host_len},
            )
            structural_signals.append("long_hostname")
        hyphen_count = host.count("-")
        if hyphen_count >= 3 or (hyphen_count >= 2 and max((len(l) for l in labels), default=0) >= 20):
            add(
                "url_structure",
                severity=0.32,
                reliability=0.80,
                title="Hostname contains excessive hyphens",
                summary=f"The hostname contains {hyphen_count} hyphens, a pattern commonly used to build lookalike domains such as 'secure-login-example'.",
                payload={"check": "excessive_hyphens", "hyphen_count": hyphen_count},
            )
            structural_signals.append("excessive_hyphens")

        if parsed.subdomain_depth >= 3:
            add(
                "url_structure",
                severity=0.45 if parsed.subdomain_depth >= 4 else 0.35,
                reliability=0.82,
                title="URL uses excessive subdomain nesting",
                summary=f"The hostname has {parsed.subdomain_depth} subdomain levels below its registrable domain ({parsed.registrable_domain}). Deep nesting can push the real domain out of view on small screens.",
                payload={
                    "check": "subdomain_depth",
                    "subdomain_depth": parsed.subdomain_depth,
                    "registrable_domain": parsed.registrable_domain,
                },
            )
            structural_signals.append("subdomain_depth")

    url_length = len(parsed.canonical_url)
    if url_length > 100:
        add(
            "url_structure",
            severity=0.45 if url_length > 500 else (0.35 if url_length > 200 else 0.25),
            reliability=0.75,
            title="URL is unusually long",
            summary=f"The normalized URL is {url_length} characters long. Long URLs can hide redirects or encoded payloads.",
            payload={"check": "url_length", "url_length": url_length},
        )
        structural_signals.append("long_url")

    # Encoding / obfuscation indicators
    percent_count = len(re.findall(r"%[0-9a-fA-F]{2}", parsed.canonical_url))
    double_encoded = "%25" in parsed.canonical_url.upper()
    suspicious_escapes = bool(re.search(r"(?i)%2f%2f|%40|%3a%2f%2f|%5c", parsed.canonical_url))
    if double_encoded or percent_count >= 3 or suspicious_escapes:
        add(
            "url_structure",
            severity=0.40 if double_encoded else 0.33,
            reliability=0.82,
            title="URL contains heavy or double percent-encoding",
            summary="Percent-encoded characters can hide the real path or destination from people and simple filters. The analyzer decoded a bounded copy only for inspection.",
            payload={
                "check": "encoded_obfuscation",
                "percent_encoded_sequences": percent_count,
                "double_encoded": double_encoded,
                "suspicious_escapes": suspicious_escapes,
            },
        )
        structural_signals.append("encoded_obfuscation")

    raw_input = parsed.raw if isinstance(parsed.raw, str) else ""
    if any(ord(ch) in C.ZERO_WIDTH_CODEPOINTS or ord(ch) in C.BIDI_CONTROL_CODEPOINTS for ch in raw_input):
        add(
            "url_structure",
            severity=0.50,
            reliability=0.85,
            title="URL contains invisible or bidirectional control characters",
            summary="Zero-width or right-to-left override characters can make a URL display differently from its actual destination.",
            payload={"check": "invisible_characters"},
        )
        structural_signals.append("invisible_chars")

    # Punycode / IDN / homoglyph structural warnings
    idn_labels = [label for label in labels if label.startswith("xn--")]
    unicode_non_ascii = host_unicode != host
    scripts = _scripts_in(host_unicode)
    mixed_script = ("latin" in scripts and any(s in scripts for s in ("cyrillic", "greek"))) or (
        len([s for s in scripts if s != "latin"]) >= 2
    )
    if unicode_non_ascii or idn_labels:
        add(
            "url_structure",
            severity=0.38,
            reliability=0.84,
            title="Hostname uses punycode / internationalized characters",
            summary="The hostname contains non-ASCII or punycode-encoded labels. Legitimate IDNs exist, but this technique is also used to imitate Latin brand names with lookalike characters.",
            payload={
                "check": "idn_punycode",
                "unicode_hostname": host_unicode,
                "ascii_hostname": host,
                "idn_label_count": len(idn_labels),
                "scripts": scripts,
            },
        )
        structural_signals.append("idn_punycode")
    if mixed_script:
        add(
            "url_structure",
            severity=0.50,
            reliability=0.88,
            title="Hostname mixes scripts (homoglyph risk)",
            summary=f"The hostname mixes {', '.join(scripts)} characters. Mixed-script hostnames are a strong indicator of a lookalike domain because letters from different alphabets can look identical.",
            payload={"check": "mixed_script_hostname", "scripts": scripts, "ascii_hostname": host},
        )
        structural_signals.append("mixed_script")

    # URL keywords (decoded, bounded)
    analysis_text = unquote_for_analysis(f"{host_unicode}{parsed.path}?{parsed.query}").lower()
    credential_terms = _token_match(C.URL_CREDENTIAL_TERMS, analysis_text)
    file_terms = [term for term in C.URL_FILE_TERMS if term in analysis_text]
    keyword_matched = bool(credential_terms or file_terms)
    if credential_terms:
        add(
            "url_structure",
            severity=0.28,
            reliability=0.70,
            title="URL contains credential, account or urgency keywords",
            summary="Words such as login, verify, secure, account or urgent are common in phishing URLs, though they also appear on legitimate sites. Treat this as a weak contextual signal.",
            payload={"check": "url_keywords", "matched_terms": credential_terms[:20]},
        )
        structural_signals.append("credential_keywords")
    if file_terms:
        add(
            "url_structure",
            severity=0.38,
            reliability=0.78,
            title="URL references a potentially dangerous file type",
            summary="The URL path or query references an executable, script, archive or macro-enabled document type: " + ", ".join(file_terms[:8]),
            payload={"check": "dangerous_file_extension", "matched_terms": file_terms[:10]},
        )
        structural_signals.append("dangerous_file_type")

    # --- domain_infrastructure ---------------------------------------------
    if not parsed.is_ip:
        tld = (parsed.tld or "").lower()
        if tld in C.SUSPICIOUS_TLDS:
            add(
                "domain_infrastructure",
                severity=0.40 if tld in _HIGH_RISK_TLDS else 0.32,
                reliability=0.76,
                title=f"Suspicious top-level domain (.{tld})",
                summary=f"The URL uses the '.{tld}' TLD, which is frequently abused for low-cost phishing campaigns. Many legitimate sites also use it, so this is a weak signal.",
                payload={"check": "suspicious_tld", "tld": tld, "registrable_domain": parsed.registrable_domain},
            )
        shortener_reg = (parsed.registrable_domain or "").lower()
        if host in C.SHORTENER_DOMAINS or shortener_reg in C.SHORTENER_DOMAINS:
            add(
                "domain_infrastructure",
                severity=0.35,
                reliability=0.85,
                title="URL uses a link shortener",
                summary="Shortened links hide the final destination until opened. Verify the destination through an official channel instead of following the short link.",
                payload={"check": "link_shortener", "shortener_host": host},
            )
        if parsed.tld and parsed.registrable_domain and parsed.subdomain_depth == 0 and "www" not in labels:
            # Informational only: no finding for a plain domain.
            pass

    # --- redirect_behavior --------------------------------------------------
    redirect_hits: list[dict[str, Any]] = []
    try:
        params = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
    except ValueError:
        params = []
    for name, value in params:
        lname = name.strip().lower()
        decoded_value = unquote_for_analysis(value)
        value_lower = decoded_value.strip().lower()
        looks_like_destination = (
            "://" in value_lower
            or value_lower.startswith("//")
            or value_lower.startswith("www.")
            or bool(re.search(r"[a-z0-9-]+\.[a-z]{2,}(?:/|$|\?)", value_lower))
        )
        if lname in C.REDIRECT_PARAMS and value.strip() and looks_like_destination:
            redirect_hits.append({"parameter": name[:64], "value_excerpt": bounded_excerpt(decoded_value, 120)})
        elif len(redirect_hits) < 5 and (value_lower.startswith("http://") or value_lower.startswith("https://")):
            # Any parameter carrying an absolute URL is worth surfacing as a redirect-like destination.
            redirect_hits.append({"parameter": name[:64], "value_excerpt": bounded_excerpt(decoded_value, 120)})
    if redirect_hits:
        add(
            "redirect_behavior",
            severity=0.45,
            reliability=0.80,
            title="URL parameter carries another destination (possible open redirect)",
            summary="A query parameter contains a destination URL. Attackers abuse open redirects on trusted sites to bounce victims to phishing pages. The destination was not fetched.",
            payload={"check": "redirect_parameter", "hits": redirect_hits[:5], "hit_count": len(redirect_hits)},
        )

    # --- brand_similarity ---------------------------------------------------
    if not parsed.is_ip:
        brands_in_host, homoglyph_used = _find_brands_in_host(parsed)
        non_official_host = [b for b in brands_in_host if not is_official_brand_domain(b, parsed.registrable_domain)]
        if non_official_host:
            brand_in_registrable = any(
                re.search(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", fold_confusables(parsed.registrable_domain or ""))
                for b in non_official_host
            )
            severity = 0.68 if homoglyph_used else (0.62 if brand_in_registrable else 0.55)
            title = (
                f"Homoglyph hostname imitates brand '{non_official_host[0]}'"
                if homoglyph_used
                else f"Hostname imitates brand '{non_official_host[0]}' on an unrelated domain"
            )
            add(
                "brand_similarity",
                severity=severity,
                reliability=0.86,
                title=title,
                summary=(
                    f"The hostname contains the brand term(s) {', '.join(non_official_host)} but the registrable domain "
                    f"'{parsed.registrable_domain}' is not in the local official-domain list for that brand. "
                    "Brand terms in subdomains or hyphenated domains are commonly used to impersonate brands. "
                    "The local catalogue may be incomplete; verify the official domain independently."
                ),
                payload={
                    "check": "brand_host_impersonation",
                    "brands": non_official_host,
                    "hostname": host,
                    "hostname_unicode": host_unicode if unicode_non_ascii else None,
                    "registrable_domain": parsed.registrable_domain,
                    "homoglyph_folding_changed_host": homoglyph_used,
                    "official_domain_match": False,
                },
            )
        if not non_official_host:
            # Brand terms only in path/query on a domain that is unrelated to the brand.
            path_brands = brand_terms_in_text(unquote_for_analysis(f"{parsed.path}?{parsed.query}"))
            non_official_path = [b for b in path_brands if not is_official_brand_domain(b, parsed.registrable_domain)]
            if non_official_path:
                add(
                    "brand_similarity",
                    severity=0.42,
                    reliability=0.76,
                    title=f"URL path references brand '{non_official_path[0]}' on an unrelated domain",
                    summary=(
                        f"The path or query mentions {', '.join(non_official_path)} while the registrable domain is "
                        f"'{parsed.registrable_domain}', which is not in the local official-domain list for that brand. "
                        "This is a common pattern for hosted phishing pages on compromised or attacker-owned sites."
                    ),
                    payload={
                        "check": "brand_path_reference",
                        "brands": non_official_path,
                        "registrable_domain": parsed.registrable_domain,
                        "hostname": host,
                    },
                )

    # Composite structural escalation: credential keywords combined with impersonation-style host.
    composite_reasons: list[str] = []
    if credential_terms and (("excessive_hyphens" in structural_signals) or any(not is_official_brand_domain(b, parsed.registrable_domain) for b in brand_terms_in_text(host_unicode))):
        composite_reasons.append("credential keywords on hyphenated or brand-like host")
    if credential_terms and not parsed.is_ip and (parsed.tld or "").lower() in C.SUSPICIOUS_TLDS:
        composite_reasons.append("credential keywords on a suspicious TLD")
    if credential_terms and parsed.has_userinfo:
        composite_reasons.append("credential keywords with userinfo obfuscation")
    if len(composite_reasons) >= 1 and credential_terms:
        add(
            "url_structure",
            severity=0.58,
            reliability=0.82,
            title="Multiple phishing-style URL patterns combine",
            summary="Credential or urgency keywords appear together with another structural phishing indicator: " + "; ".join(composite_reasons) + ". This combination is suspicious even though each individual signal is weak.",
            payload={
                "check": "composite_url_pattern",
                "reasons": composite_reasons,
                "matched_terms": credential_terms[:10],
            },
        )

    # --- Assemble findings: positives, clean checks, coverage gaps ----------
    findings.extend(f for category in PROFILE_CATEGORIES for f in positives[category])

    for category in PROFILE_CATEGORIES:
        if positives[category]:
            continue
        # IP literals have no domain registration/TLD to judge; report a gap instead of clean.
        if category == "domain_infrastructure" and parsed.is_ip:
            continue
        rel, title, summary = _CLEAN_META[category]
        payload: dict[str, Any] = {"check": f"{category}_clean", "static_checks_only": True}
        if category == "domain_infrastructure":
            payload.update({"tld": parsed.tld, "registrable_domain": parsed.registrable_domain})
        findings.append(
            clean_finding(
                category=category,
                reliability=rel,
                source_name={
                    "url_structure": SOURCE_URL_STRUCTURE,
                    "domain_infrastructure": SOURCE_DOMAIN_INFRA,
                    "redirect_behavior": SOURCE_REDIRECT,
                    "brand_similarity": SOURCE_BRAND,
                }[category],
                title=title,
                summary=summary,
                payload=payload,
            )
        )

    # Coverage gaps (never treated as clean; do not mark categories present).
    findings.append(
        gap_finding(
            category="threat_intel",
            reliability=1.0,
            source_name=SOURCE_URL_GAP,
            title="Threat-intelligence reputation was not queried",
            summary="The static URL analyzer does not call external reputation providers. Missing reputation data is not evidence that the URL is clean.",
            payload={"check": "threat_intel", "performed": False, "reason": "static_analyzer_no_provider_calls"},
        )
    )
    findings.append(
        gap_finding(
            category="domain_infrastructure",
            reliability=1.0,
            source_name=SOURCE_URL_GAP,
            title="Domain registration, DNS and TLS were not evaluated",
            summary="RDAP registration age, DNS records and TLS certificates are external checks that were not performed by the static analyzer.",
            payload={"check": "domain_external", "performed": False, "checks_not_run": ["rdap", "dns", "tls"]},
        )
    )
    findings.append(
        gap_finding(
            category="redirect_behavior",
            reliability=1.0,
            source_name=SOURCE_URL_GAP,
            title="Live redirect chain and page content were not inspected",
            summary="The URL analyzer never fetches the URL, so server-side redirects, meta-refresh/JavaScript redirects and rendered page content are unverified.",
            payload={"check": "live_redirect_chain", "performed": False, "reason": "static_analyzer_no_fetch"},
        )
    )

    # --- Indicators ---------------------------------------------------------
    indicators: list[ExtractedIndicator] = [
        make_indicator("url", parsed.canonical_url, parsed.unicode_url),
    ]
    if parsed.is_ip:
        indicators.append(make_indicator("ip", parsed.hostname_ascii, parsed.hostname_ascii))
    else:
        indicators.append(
            make_indicator("domain", parsed.hostname_ascii, parsed.hostname_unicode)
        )
        if parsed.registrable_domain and parsed.registrable_domain != parsed.hostname_ascii:
            indicators.append(make_indicator("domain", parsed.registrable_domain, parsed.registrable_domain))

    normalized = parsed.to_public_dict()
    normalized.update(
        {
            "input_length": len(url) if isinstance(url, str) else 0,
            "query_parameter_count": len(params),
            "credential_keyword_matches": credential_terms[:20],
            "file_extension_matches": file_terms[:10],
            "brands_referenced": sorted(
                set(brand_terms_in_text(unquote_for_analysis(f"{host_unicode}{parsed.path}?{parsed.query}")))
            ),
            "structural_signals": sorted(set(structural_signals)),
            "static_analysis_only": True,
            "network_fetch_performed": False,
        }
    )

    return DetectionResult(
        artifact_type="url",
        normalized_artifact=normalized,
        findings=findings,
        extracted_indicators=dedupe_indicators(indicators),
        warnings=[],
        module_versions=dict(C.MODULE_VERSIONS),
    )


def url_analysis_failure_result(url: str, error: Exception) -> dict[str, Any]:
    """Small helper for folding invalid/unsupported links inside email/message/QR analyzers."""
    scheme = getattr(error, "scheme", None)
    return {
        "url_excerpt": bounded_excerpt(strip_control_chars(str(url)), 160),
        "error": str(error)[:200],
        "error_type": type(error).__name__,
        "scheme": scheme if isinstance(scheme, str) else None,
        "is_unsupported_scheme": isinstance(error, UnsupportedSchemeError),
        "is_invalid_url": isinstance(error, InvalidURLError),
    }


__all__ = ["analyze_url", "url_analysis_failure_result"]
