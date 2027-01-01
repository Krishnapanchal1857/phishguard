"""Deterministic, offline feature extraction for PhishGuard AI ML models.

Design rules
------------
* **No network access** of any kind. Everything here is pure string parsing.
* **Deterministic**: the same artifact always produces the same feature values and the
  same ordering. No clocks, randomness, environment lookups or global mutable state.
* **Versioned**: ``FEATURE_SCHEMA_VERSION`` is bumped whenever a feature is added,
  removed, renamed or its definition changes. Training metadata and model artifacts
  record the schema version; inference refuses artifacts whose feature schema is not
  understood by this package.
* **Single source of truth**: training, evaluation, explanation and serving all call
  the functions in this module. There is no separate serving-side preprocessor.

Feature values are finite floats. Missing/unparseable inputs degrade to ``0.0`` for the
affected feature rather than raising, except for unsupported artifact types or empty
artifacts (the OOD detector / inference layer treats those explicitly).

The lexical lexicons below are intentionally small, versioned and transparent. They are
heuristic indicators used as model inputs, **not** verdicts.
"""

from __future__ import annotations

import hashlib
import html as _html
import ipaddress
import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from email import policy as email_policy
from email.parser import Parser as EmailParser
from email.utils import getaddresses
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit

FEATURE_SCHEMA_VERSION = "features-v1"
LEXICON_VERSION = "lexicons-v1"

SUPPORTED_ARTIFACT_TYPES: tuple[str, ...] = ("url", "email", "message")
ARTIFACT_TYPE_ALIASES: dict[str, str] = {"sms": "message"}

# Input caps keep extraction bounded in memory and time. Truncation is deterministic
# (prefix) and documented in docs/feature-spec.md.
MAX_URL_INPUT_CHARS = 16_384
MAX_EMAIL_INPUT_CHARS = 200_000
MAX_EMAIL_BODY_CHARS = 100_000
MAX_MESSAGE_INPUT_CHARS = 20_000
MAX_MODEL_TEXT_CHARS = 50_000
MAX_LINKS_INSPECTED = 200


# --------------------------------------------------------------------------------------
# Versioned lexicons (LEXICON_VERSION = "lexicons-v1")
# --------------------------------------------------------------------------------------

URL_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure", "security",
    "account", "accounts", "update", "confirm", "confirmation", "password", "passwd",
    "banking", "netbanking", "wallet", "billing", "invoice", "payment", "support",
    "recovery", "unlock", "suspended", "kyc", "otp", "authenticate", "webscr",
    "customer", "client", "portal", "validate", "reactivate", "restore", "alert",
)

# Public TLDs frequently (but not exclusively) abused; membership is a feature only.
SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    "zip", "mov", "top", "xyz", "click", "link", "live", "country", "gq", "tk", "ml",
    "cf", "work", "buzz", "rest", "cam", "sbs", "icu", "cfd", "quest", "monster",
    "bond", "cyou", "lol", "surf", "bar", "beauty", "hair", "skin", "makeup",
    "autos", "boats", "christmas", "mom", "uno", "sport", "football", "date",
    "review", "stream", "download", "racing", "win", "bid", "loan", "men", "loan",
})

SHORTENER_DOMAINS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "t.ly", "s.id",
    "clck.ru", "shorte.st", "adf.ly", "bl.ink", "trib.al", "v.gd", "bc.vc",
})

URL_BRAND_WORDS: tuple[str, ...] = (
    "paypal", "microsoft", "apple", "amazon", "google", "facebook", "instagram",
    "whatsapp", "netflix", "linkedin", "dropbox", "adobe", "icloud", "outlook",
    "office365", "dhl", "fedex", "ups", "usps", "irs", "hmrc", "sbi", "hdfc",
    "icici", "axis", "kotak", "paytm", "phonepe", "gpay", "flipkart", "myntra",
    "netflix", "steam", "binance", "coinbase", "metamask",
)

SUSPICIOUS_URL_EXTENSIONS: tuple[str, ...] = (
    "exe", "scr", "apk", "zip", "rar", "7z", "iso", "js", "hta", "bat", "cmd", "msi",
    "jar", "ps1", "vbs", "docm", "xlsm", "pptm", "lnk", "reg", "cpl",
)

REDIRECT_PARAM_NAMES: frozenset[str] = frozenset({
    "redirect", "redirect_uri", "redirect_url", "url", "uri", "next", "goto", "go",
    "return", "returnurl", "return_url", "continue", "dest", "destination", "target",
    "r", "u", "link", "forward",
})

FREEMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "aol.com", "icloud.com",
    "me.com", "proton.me", "protonmail.com", "mail.com", "gmx.com", "yandex.com",
    "zoho.com", "rediffmail.com", "inbox.com",
})

SUSPICIOUS_ATTACHMENT_EXTENSIONS: tuple[str, ...] = (
    "exe", "scr", "apk", "js", "jse", "hta", "bat", "cmd", "msi", "jar", "ps1", "vbs",
    "wsf", "iso", "lnk", "zip", "rar", "7z", "docm", "xlsm", "pptm", "html", "htm",
    "svg", "one", "reg",
)

EMAIL_URGENCY_PHRASES: tuple[str, ...] = (
    "urgent", "immediately", "act now", "final notice", "last warning", "expires today",
    "within 24 hours", "within 48 hours", "as soon as possible", "right away",
    "time sensitive", "time-sensitive", "immediate action", "urgent action required",
    "तुरंत", "जल्दी", "तातडीने", "लगेच",
)
EMAIL_CREDENTIAL_PHRASES: tuple[str, ...] = (
    "password", "credential", "credentials", "login", "log in", "sign in", "signin",
    "verify your account", "verify account", "confirm your identity", "confirm identity",
    "update your password", "reset your password", "otp", "one-time password",
    "one time password", "pin", "cvv", "security code", "two-factor", "2fa",
    "mfa", "reactivate your account", "unlock your account", "account will be closed",
    "account will be suspended", "account suspended", "unusual sign-in",
    "unusual activity",
)
EMAIL_PAYMENT_PHRASES: tuple[str, ...] = (
    "invoice", "payment", "wire transfer", "bank transfer", "bank details", "remittance",
    "purchase order", "gift card", "itunes card", "steam card", "bitcoin", "crypto",
    "cryptocurrency", "refund", "tax refund", "outstanding balance", "overdue",
    "pay now", "billing", "payroll", "direct deposit", "update payment",
    "update your billing", "update billing",
)
EMAIL_THREAT_PHRASES: tuple[str, ...] = (
    "suspended", "deactivated", "terminated", "closed", "blocked", "locked",
    "legal action", "law enforcement", "unauthorized access", "unauthorised access",
    "security breach", "compromised", "failure to comply", "penalty", "fine",
    "account closure", "will be deleted", "permanently deleted", "avoid suspension",
)
EMAIL_ACCOUNT_PHRASES: tuple[str, ...] = (
    "account", "your account", "user account", "online account", "customer id",
    "customer number", "client id", "membership", "profile", "mailbox",
)
EMAIL_GREETING_PHRASES: tuple[str, ...] = (
    "dear customer", "dear user", "dear valued customer", "valued customer",
    "dear account holder", "dear client", "dear member", "dear sir/madam",
    "dear customer service",
)

MESSAGE_URGENCY_PHRASES: tuple[str, ...] = (
    "urgent", "immediately", "act now", "last chance", "final notice", "hurry",
    "expires today", "within 24 hours", "as soon as possible", "right now",
    "तुरंत", "जल्दी", "अभी", "तातडीने", "लगेच", "आत्ता",
)
MESSAGE_CREDENTIAL_PHRASES: tuple[str, ...] = (
    "otp", "one-time password", "one time password", "pin", "cvv", "password",
    "aadhaar", "aadhar", "pan card", "atm pin", "upi pin", "mpin", "netbanking password",
    "card number", "expiry date", "ओटीपी", "पिन", "सीवीवी", "पासवर्ड", "आधार", "पॅन",
)
MESSAGE_PAYMENT_PHRASES: tuple[str, ...] = (
    "refund", "lottery", "prize", "winner", "cashback", "bonus", "loan approved",
    "send money", "receive money", "transfer money", "upi", "paytm", "phonepe", "gpay",
    "google pay", "request money", "collect request", "scan qr", "lucky draw",
    "रिफंड", "लॉटरी", "इनाम", "कैशबैक", "पैसे भेजें", "पैसे पाठवा", "पैसे पाठवा",
    "यूपीआई", "रक्कम", "बक्षीस",
)
MESSAGE_KYC_PHRASES: tuple[str, ...] = (
    "kyc", "kyc update", "re-kyc", "update kyc", "pan update", "aadhaar link",
    "link aadhaar", "ekyc", "केवाईसी", "केवायसी", "आधार लिंक", "पॅन अपडेट",
)
MESSAGE_DELIVERY_PHRASES: tuple[str, ...] = (
    "parcel", "package", "delivery", "courier", "customs duty", "customs clearance",
    "shipment", "redelivery", "failed delivery", "address incomplete",
    "पार्सल", "डिलीवरी", "कुरिअर", "पार्सल", "डिलिव्हरी",
)
MESSAGE_THREAT_PHRASES: tuple[str, ...] = (
    "blocked", "suspended", "deactivated", "expire", "expires", "expiring",
    "will be closed", "account closed", "disconnected", "legal action", "penalty",
    "बंद", "निलंबित", "समाप्त", "ब्लॉक", "बंद केले", "निलंबित केले", "कालबाह्य",
)
MESSAGE_AUTHORITY_PHRASES: tuple[str, ...] = (
    "dear customer", "dear user", "dear sir", "dear madam", "bank", "income tax",
    "government", "gst", "customs", "police", "cyber cell", "prize committee",
    "ग्राहक", "प्रिय ग्राहक", "बँक", "बैंक", "सरकार", "पोलीस", "पोलिस",
)

# Distinctive markers used only for a transparent Devanagari heuristic (hi vs mr).
# This is a script/lexical hint, not a trained language identifier; see feature-spec.md.
_HINDI_MARKERS: tuple[str, ...] = (
    "है", "हैं", "करें", "करना", "करे", "आपका", "आपके", "आपकी", "जल्दी", "रुपए",
    "खाता", "बैंक", "सकता", "सकती", "होगा", "होने", "वाले", "सूचना", "समस्या",
)
_MARATHI_MARKERS: tuple[str, ...] = (
    "आहे", "आहेत", "करा", "तुमचा", "तुमचे", "तुमच्या", "लगेच", "तातडीने", "खाते",
    "बँक", "आपले", "शकतो", "शकता", "करण्यास", "तसेच", "सूचना", "समस्या", "मिळाली",
)

_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_PERCENT_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_ASCII_LINK_RE = re.compile(r"https?://[^\s<>\"'\)\]\}]+", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_HTML_FORM_RE = re.compile(r"<form\b", re.IGNORECASE)
_HTML_SCRIPT_RE = re.compile(r"<script\b", re.IGNORECASE)
_UPI_LINK_RE = re.compile(r"upi://", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)")
_EMAIL_ADDR_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_CURRENCY_SYMBOLS: tuple[str, ...] = ("₹", "$", "€", "£", "¥", "₽")
_CURRENCY_WORDS: tuple[str, ...] = ("rs.", "rs ", "inr", "rupees", "रुपये", "रुपए", "रुपयां")


# --------------------------------------------------------------------------------------
# Feature specifications
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FeatureSpec:
    """Metadata for one model feature."""

    name: str
    title: str
    description: str
    min_value: float = 0.0
    max_value: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "min_value": self.min_value,
            "max_value": self.max_value,
        }


def _specs(*rows: tuple[str, str, str]) -> tuple[FeatureSpec, ...]:
    return tuple(FeatureSpec(name=n, title=t, description=d) for n, t, d in rows)


URL_FEATURES: tuple[FeatureSpec, ...] = _specs(
    ("url_length", "URL length", "Number of characters in the trimmed URL string."),
    ("host_length", "Host length", "Number of characters in the lower-cased host (hostname)."),
    ("path_length", "Path length", "Number of characters in the URL path component."),
    ("query_length", "Query length", "Number of characters in the URL query component."),
    ("has_scheme", "Has scheme", "1.0 if the input explicitly carries a scheme ('://'), else 0.0."),
    ("has_https", "Uses HTTPS", "1.0 if the explicit scheme is https. This is NOT a trust signal."),
    ("has_userinfo", "Userinfo present", "1.0 if the authority contains userinfo ('@' before the host)."),
    ("num_at_symbols", "At-symbols", "Count of '@' characters in the full URL string."),
    ("has_ip_host", "IP-literal host", "1.0 if the parsed host is an IPv4/IPv6 literal."),
    ("num_dots_host", "Dots in host", "Count of '.' characters in the host."),
    ("num_subdomains", "Subdomain labels", "Number of host labels beyond the naive registrable domain (labels minus 2, min 0)."),
    ("num_hyphens_host", "Hyphens in host", "Count of '-' characters in the host."),
    ("num_digits_host", "Digits in host", "Count of decimal digits in the host."),
    ("digit_ratio_host", "Digit ratio (host)", "Digits in host divided by host length (0 if empty)."),
    ("host_entropy", "Host entropy", "Shannon entropy (bits/char) of the host string."),
    ("host_is_punycode_or_unicode", "IDN / punycode host", "1.0 if the host contains 'xn--' or non-ASCII characters."),
    ("has_explicit_port", "Explicit port", "1.0 if theURL explicitly specifies a port."),
    ("has_nonstandard_port", "Non-standard port", "1.0 if an explicit port is present and is not 80 or 443."),
    ("path_depth", "Path depth", "Number of non-empty path segments."),
    ("num_slashes_path", "Slashes in path", "Count of '/' characters in the path."),
    ("has_double_slash_path", "Double slash in path", "1.0 if the path contains '//'."),
    ("num_query_params", "Query parameters", "Number of query parameters (blank values kept)."),
    ("num_percent_encoded", "Percent-encoded octets", "Count of %XX escapes in the full URL."),
    ("num_equals", "Equals signs", "Count of '=' characters in the full URL."),
    ("num_ampersands", "Ampersands", "Count of '&' characters in the full URL."),
    ("num_underscores", "Underscores", "Count of '_' characters in the full URL."),
    ("num_hyphens_path", "Hyphens in path", "Count of '-' characters in the path."),
    ("url_entropy", "URL entropy", "Shannon entropy (bits/char) of the full URL string."),
    ("digit_ratio_url", "Digit ratio (URL)", "Digits in the full URL divided by URL length."),
    ("uppercase_ratio_url", "Uppercase letter ratio (URL)", "Uppercase letters divided by all letters in the URL."),
    ("num_non_ascii", "Non-ASCII characters", "Count of characters with code point > 127 in the full URL."),
    ("has_fragment", "Has fragment", "1.0 if a '#' fragment is present."),
    ("suspicious_keyword_count", "Suspicious keyword count", "Occurrences of LEXICON_VERSION URL_KEYWORDS tokens in the URL."),
    ("brand_keyword_count", "Brand token count", "Occurrences of URL_BRAND_WORDS tokens anywhere in the URL."),
    ("brand_outside_registrable_domain", "Brand tokens outside domain", "Brand tokens in subdomains, path, query or userinfo where the naive registrable domain does not contain that brand."),
    ("suspicious_tld", "Suspicious TLD", "1.0 if the final host label is in the versioned SUSPICIOUS_TLDS list."),
    ("tld_length", "TLD length", "Length of the final host label (0 if no host)."),
    ("is_shortener", "URL shortener domain", "1.0 if the host matches a domain in the versioned SHORTENER_DOMAINS list."),
    ("num_suspicious_extensions", "Suspicious file extensions", "Path segments ending in a versioned SUSPICIOUS_URL_EXTENSIONS suffix."),
    ("query_has_url", "URL inside query", "1.0 if the query contains an http(s) URL in plain or percent-encoded form."),
    ("query_has_redirect_param", "Redirect-like parameter", "1.0 if any query parameter name is in REDIRECT_PARAM_NAMES."),
)

EMAIL_FEATURES: tuple[FeatureSpec, ...] = _specs(
    ("subject_length", "Subject length", "Characters in the decoded Subject header."),
    ("body_length", "Body length", "Characters in the extracted plain-text body (HTML stripped if only HTML exists)."),
    ("body_word_count", "Body word count", "Whitespace-delimited tokens in the extracted body."),
    ("has_html", "HTML body", "1.0 if an HTML part or HTML body is present."),
    ("has_html_form", "HTML form", "1.0 if the HTML content contains a <form> element."),
    ("has_html_script", "HTML script", "1.0 if the HTML content contains a <script> element."),
    ("num_links", "Link count", "Count of http(s) URLs found in subject, body text and raw HTML (capped)."),
    ("num_unique_link_domains", "Unique link domains", "Distinct lower-cased hosts among extracted links."),
    ("num_http_links", "Plain HTTP links", "Links whose scheme is http://."),
    ("num_ip_literal_links", "IP-literal links", "Links whose host is an IP address literal."),
    ("num_shortened_links", "Shortened links", "Links whose host matches SHORTENER_DOMAINS."),
    ("num_suspicious_tld_links", "Suspicious-TLD links", "Links whose host TLD is in SUSPICIOUS_TLDS."),
    ("num_attachments", "Attachment count", "Email parts with an attachment disposition or filename."),
    ("num_suspicious_attachments", "Suspicious attachments", "Attachments whose filename extension is in SUSPICIOUS_ATTACHMENT_EXTENSIONS."),
    ("uppercase_ratio_subject", "Uppercase ratio (subject)", "Uppercase letters divided by all letters in the subject."),
    ("uppercase_ratio_body", "Uppercase ratio (body)", "Uppercase letters divided by all letters in the body."),
    ("digit_ratio_subject", "Digit ratio (subject)", "Digits divided by subject length."),
    ("digit_ratio_body", "Digit ratio (body)", "Digits divided by body length."),
    ("exclamation_count", "Exclamation marks", "Count of '!' in subject and body."),
    ("question_count", "Question marks", "Count of '?' in subject and body."),
    ("currency_symbol_count", "Currency mentions", "Count of currency symbols and words (see LEXICON_VERSION)."),
    ("non_ascii_ratio", "Non-ASCII ratio", "Non-ASCII characters divided by subject+body length."),
    ("urgency_keyword_count", "Urgency phrases", "Occurrences of EMAIL_URGENCY_PHRASES in subject and body."),
    ("credential_keyword_count", "Credential phrases", "Occurrences of EMAIL_CREDENTIAL_PHRASES in subject and body."),
    ("payment_keyword_count", "Payment phrases", "Occurrences of EMAIL_PAYMENT_PHRASES in subject and body."),
    ("threat_keyword_count", "Threat phrases", "Occurrences of EMAIL_THREAT_PHRASES in subject and body."),
    ("account_keyword_count", "Account phrases", "Occurrences of EMAIL_ACCOUNT_PHRASES in subject and body."),
    ("greeting_keyword_count", "Generic greeting phrases", "Occurrences of EMAIL_GREETING_PHRASES in subject and body."),
    ("from_has_display_name", "From has display name", "1.0 if the From header contains a non-empty display name."),
    ("from_is_freemail", "Free-mail sender", "1.0 if the From address domain is in FREEMAIL_DOMAINS."),
    ("display_name_has_brand", "Brand in display name", "Brand tokens from URL_BRAND_WORDS present in the From display name."),
    ("from_reply_to_mismatch", "From/Reply-To mismatch", "1.0 if both From and Reply-To domains exist and differ."),
    ("from_return_path_mismatch", "From/Return-Path mismatch", "1.0 if both From and Return-Path domains exist and differ."),
    ("num_recipients", "Recipient count", "Number of addresses parsed from the To header."),
    ("has_auth_results", "Authentication-Results header", "1.0 if an Authentication-Results header is present (untrusted claim; parse only)."),
    ("auth_spf_fail", "SPF fail claim", "1.0 if Authentication-Results text claims spf=fail or spf=softfail."),
    ("auth_dkim_fail", "DKIM fail claim", "1.0 if Authentication-Results text claims dkim=fail."),
    ("auth_dmarc_fail", "DMARC fail claim", "1.0 if Authentication-Results text claims dmarc=fail."),
)

MESSAGE_FEATURES: tuple[FeatureSpec, ...] = _specs(
    ("text_length", "Text length", "Characters in the NFKC-normalised, trimmed message."),
    ("word_count", "Word count", "Whitespace-delimited tokens in the message."),
    ("digit_ratio", "Digit ratio", "Digits divided by text length."),
    ("uppercase_ratio", "Uppercase ratio", "Uppercase letters divided by all letters."),
    ("non_ascii_ratio", "Non-ASCII ratio", "Non-ASCII characters divided by text length."),
    ("has_devanagari", "Contains Devanagari", "1.0 if any character is in the Devanagari block U+0900-U+097F."),
    ("devanagari_ratio", "Devanagari letters ratio", "Devanagari letters divided by all letters."),
    ("exclamation_count", "Exclamation marks", "Count of '!' characters."),
    ("question_count", "Question marks", "Count of '?' characters."),
    ("currency_symbol_count", "Currency mentions", "Count of currency symbols/words (₹, $, €, £, Rs, INR, rupees, रुपये...)."),
    ("num_links", "Link count", "Count of http(s) URLs in the message."),
    ("num_unique_link_domains", "Unique link domains", "Distinct hosts among extracted links."),
    ("num_shortened_links", "Shortened links", "Links whose host matches SHORTENER_DOMAINS."),
    ("num_ip_literal_links", "IP-literal links", "Links whose host is an IP address literal."),
    ("has_upi_mention", "UPI mention", "1.0 if 'upi' appears as a token (case-insensitive)."),
    ("has_upi_link", "UPI deep link", "1.0 if the text contains a 'upi://' link."),
    ("num_phone_numbers", "Phone numbers", "Count of Indian-mobile-style 10-digit numbers (heuristic regex)."),
    ("urgency_keyword_count", "Urgency phrases", "Occurrences of MESSAGE_URGENCY_PHRASES."),
    ("credential_keyword_count", "Credential phrases", "Occurrences of MESSAGE_CREDENTIAL_PHRASES."),
    ("payment_keyword_count", "Payment/prize phrases", "Occurrences of MESSAGE_PAYMENT_PHRASES."),
    ("kyc_keyword_count", "KYC phrases", "Occurrences of MESSAGE_KYC_PHRASES."),
    ("delivery_keyword_count", "Delivery phrases", "Occurrences of MESSAGE_DELIVERY_PHRASES."),
    ("threat_keyword_count", "Threat/expiry phrases", "Occurrences of MESSAGE_THREAT_PHRASES."),
    ("authority_keyword_count", "Authority phrases", "Occurrences of MESSAGE_AUTHORITY_PHRASES."),
)

FEATURE_SCHEMAS: dict[str, tuple[FeatureSpec, ...]] = {
    "url": URL_FEATURES,
    "email": EMAIL_FEATURES,
    "message": MESSAGE_FEATURES,
}


def normalize_artifact_type(artifact_type: str) -> str:
    """Return the canonical artifact type or raise ``ValueError``."""
    if not isinstance(artifact_type, str):
        raise ValueError(f"artifact_type must be a string, got {type(artifact_type).__name__}")
    key = artifact_type.strip().lower()
    key = ARTIFACT_TYPE_ALIASES.get(key, key)
    if key not in SUPPORTED_ARTIFACT_TYPES:
        raise ValueError(
            f"unsupported artifact_type {artifact_type!r}; expected one of {SUPPORTED_ARTIFACT_TYPES}"
        )
    return key


def feature_schema(artifact_type: str) -> tuple[FeatureSpec, ...]:
    """Return the ordered feature specifications for an artifact type."""
    return FEATURE_SCHEMAS[normalize_artifact_type(artifact_type)]


def feature_names(artifact_type: str) -> list[str]:
    """Return the ordered feature names for an artifact type."""
    return [spec.name for spec in feature_schema(artifact_type)]


def feature_schema_document() -> dict[str, Any]:
    """Serialisable description of the complete feature schema."""
    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "lexicon_version": LEXICON_VERSION,
        "artifact_types": {
            artifact_type: [spec.to_dict() for spec in specs]
            for artifact_type, specs in FEATURE_SCHEMAS.items()
        },
    }


# --------------------------------------------------------------------------------------
# Small deterministic helpers
# --------------------------------------------------------------------------------------


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 6)


def _ratio(numerator: float, denominator: float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0


def _uppercase_ratio(text: str) -> float:
    letters = sum(1 for ch in text if ch.isalpha())
    upper = sum(1 for ch in text if ch.isupper())
    return _ratio(upper, letters)


def _digit_ratio(text: str) -> float:
    return _ratio(sum(1 for ch in text if ch.isdigit()), len(text))


def _non_ascii_ratio(text: str) -> float:
    return _ratio(sum(1 for ch in text if ord(ch) > 127), len(text))


def _count_phrase(haystack_lower: str, phrase_lower: str) -> int:
    """Count phrase occurrences with ASCII token boundaries; substring for non-ASCII."""
    if not phrase_lower or not haystack_lower:
        return 0
    if phrase_lower.isascii():
        pattern = r"(?<![a-z0-9])" + re.escape(phrase_lower) + r"(?![a-z0-9])"
        return len(re.findall(pattern, haystack_lower))
    return haystack_lower.count(phrase_lower)


def _count_phrases(haystack_lower: str, phrases: Sequence[str]) -> float:
    return float(sum(_count_phrase(haystack_lower, p.lower()) for p in phrases))


def _tokens(lower_text: str) -> list[str]:
    return _TOKEN_RE.findall(lower_text)


def _count_currency(text_lower: str) -> float:
    total = 0
    for sym in _CURRENCY_SYMBOLS:
        total += text_lower.count(sym)
    for word in _CURRENCY_WORDS:
        if word.isascii():
            total += _count_phrase(text_lower, word.strip())
        else:
            total += text_lower.count(word)
    return float(total)


def _extract_first_string(artifact: Any, keys: Sequence[str], *, field_name: str) -> str:
    if isinstance(artifact, str):
        return artifact
    if isinstance(artifact, Mapping):
        for key in keys:
            if key in artifact and artifact[key] is not None:
                value = artifact[key]
                if isinstance(value, str):
                    return value
                raise TypeError(f"{field_name} mapping field {key!r} must be a string")
        return ""
    raise TypeError(f"{field_name} artifact must be a string or mapping, got {type(artifact).__name__}")


def _normalise_unicode(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _collapse_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _host_matches_domain(host: str, domains: frozenset[str] | tuple[str, ...]) -> bool:
    host = host.rstrip(".").lower()
    if not host:
        return False
    for domain in domains:
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _strip_link_punctuation(link: str) -> str:
    return link.rstrip(".,;:!?)]}\"'")


def _extract_links(text: str) -> list[str]:
    links: list[str] = []
    for match in _ASCII_LINK_RE.finditer(text):
        if len(links) >= MAX_LINKS_INSPECTED:
            break
        link = _strip_link_punctuation(match.group(0))
        if link:
            links.append(link)
    return links


def _link_host(link: str) -> str:
    try:
        parts = urlsplit(link)
        return (parts.hostname or "").lower()
    except ValueError:
        return ""


# --------------------------------------------------------------------------------------
# URL features
# --------------------------------------------------------------------------------------


def _normalise_url(artifact: Any) -> str:
    raw = _extract_first_string(artifact, ("url", "artifact", "value", "text"), field_name="URL")
    return raw.strip()[:MAX_URL_INPUT_CHARS]


def _parse_url_for_features(url: str) -> dict[str, Any]:
    """Parse a URL without network access, tolerating missing schemes and bad ports."""
    has_explicit_scheme = bool(_URL_SCHEME_RE.match(url))
    parse_target = url
    if not has_explicit_scheme:
        parse_target = "http://" + url[2:] if url.startswith("//") else "http://" + url
    scheme = ""
    netloc = ""
    path = ""
    query = ""
    fragment = ""
    host = ""
    port: int | None = None
    try:
        parts = urlsplit(parse_target)
        scheme = parts.scheme or ""
        netloc = parts.netloc or ""
        path = parts.path or ""
        query = parts.query or ""
        fragment = parts.fragment or ""
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        # Extremely malformed authority (e.g. unmatched IPv6 bracket): fall back to a
        # simple deterministic split so extraction still yields features.
        remainder = parse_target.split("://", 1)[1] if "://" in parse_target else parse_target
        authority, _, rest = remainder.partition("/")
        netloc = authority
        path, _, query = rest.partition("?")
        query, _, fragment = query.partition("#")
        scheme = parse_target.split("://", 1)[0] if "://" in parse_target else ""
        host = authority.rsplit("@", 1)[-1].split(":", 1)[0].lower()
    if not has_explicit_scheme:
        scheme = ""
    has_userinfo = "@" in netloc
    return {
        "has_explicit_scheme": has_explicit_scheme,
        "scheme": scheme.lower(),
        "netloc": netloc,
        "host": host,
        "port": port,
        "path": path,
        "query": query,
        "fragment": fragment,
        "has_userinfo": has_userinfo,
    }


def extract_url_features(artifact: Any) -> dict[str, float]:
    """Extract deterministic lexical/structural features from a URL string."""
    url = _normalise_url(artifact)
    parsed = _parse_url_for_features(url)
    host = parsed["host"]
    netloc = parsed["netloc"]
    path = parsed["path"]
    query = parsed["query"]
    fragment = parsed["fragment"]
    lower_url = url.lower()

    is_ip = _is_ip_host(host)
    labels = [label for label in host.strip(".").split(".") if label]
    tld = labels[-1] if labels and not is_ip else ""
    registrable_labels = labels[-2:] if len(labels) >= 2 and not is_ip else labels[:]
    registrable = ".".join(registrable_labels)
    subdomain_labels = labels[:-2] if len(labels) > 2 and not is_ip else []

    try:
        query_pairs = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        query_pairs = []
    query_param_names = {key.lower() for key, _ in query_pairs}

    tokens = _tokens(lower_url)
    token_counts = Counter(tokens)
    suspicious_keyword_count = sum(token_counts[kw] for kw in URL_KEYWORDS if kw in token_counts)
    brand_counts = {brand: token_counts[brand] for brand in URL_BRAND_WORDS if token_counts[brand]}

    path_segments = [seg for seg in path.split("/") if seg]
    path_lower = path.lower()
    query_lower = query.lower()
    outside_tokens = Counter(
        _tokens(" ".join(subdomain_labels))
        + _tokens(" ".join(seg for seg in path_segments))
        + _tokens(query_lower)
        + _tokens(netloc.split("@", 1)[0] if parsed["has_userinfo"] else "")
    )
    registrable_token_set = set(_tokens(registrable))
    outside_brands = sum(
        count
        for brand, count in outside_tokens.items()
        if brand in brand_counts and brand not in registrable_token_set
    )

    suspicious_ext_count = 0
    for segment in path_segments:
        seg_lower = segment.lower()
        for ext in SUSPICIOUS_URL_EXTENSIONS:
            if seg_lower.endswith("." + ext):
                suspicious_ext_count += 1
                break

    port = parsed["port"]
    explicit_port = port is not None
    nonstandard_port = explicit_port and port not in (80, 443)

    features: dict[str, float] = {
        "url_length": float(len(url)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "has_scheme": 1.0 if parsed["has_explicit_scheme"] else 0.0,
        "has_https": 1.0 if parsed["scheme"] == "https" else 0.0,
        "has_userinfo": 1.0 if parsed["has_userinfo"] else 0.0,
        "num_at_symbols": float(url.count("@")),
        "has_ip_host": 1.0 if is_ip else 0.0,
        "num_dots_host": float(host.count(".")),
        "num_subdomains": float(len(subdomain_labels)),
        "num_hyphens_host": float(host.count("-")),
        "num_digits_host": float(sum(1 for ch in host if ch.isdigit())),
        "digit_ratio_host": _digit_ratio(host),
        "host_entropy": _shannon_entropy(host),
        "host_is_punycode_or_unicode": 1.0
        if ("xn--" in host or any(ord(ch) > 127 for ch in host))
        else 0.0,
        "has_explicit_port": 1.0 if explicit_port else 0.0,
        "has_nonstandard_port": 1.0 if nonstandard_port else 0.0,
        "path_depth": float(len(path_segments)),
        "num_slashes_path": float(path.count("/")),
        "has_double_slash_path": 1.0 if "//" in path else 0.0,
        "num_query_params": float(len(query_pairs)),
        "num_percent_encoded": float(len(_PERCENT_ENCODED_RE.findall(url))),
        "num_equals": float(url.count("=")),
        "num_ampersands": float(url.count("&")),
        "num_underscores": float(url.count("_")),
        "num_hyphens_path": float(path.count("-")),
        "url_entropy": _shannon_entropy(url),
        "digit_ratio_url": _digit_ratio(url),
        "uppercase_ratio_url": _uppercase_ratio(url),
        "num_non_ascii": float(sum(1 for ch in url if ord(ch) > 127)),
        "has_fragment": 1.0 if fragment else 0.0,
        "suspicious_keyword_count": float(suspicious_keyword_count),
        "brand_keyword_count": float(sum(brand_counts.values())),
        "brand_outside_registrable_domain": float(outside_brands),
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "tld_length": float(len(tld)),
        "is_shortener": 1.0 if _host_matches_domain(host, SHORTENER_DOMAINS) else 0.0,
        "num_suspicious_extensions": float(suspicious_ext_count),
        "query_has_url": 1.0
        if (re.search(r"https?://", query_lower) or "http%3a%2f%2f" in query_lower or "https%3a%2f%2f" in query_lower)
        else 0.0,
        "query_has_redirect_param": 1.0 if (query_param_names & REDIRECT_PARAM_NAMES) else 0.0,
    }
    return _ordered(features, URL_FEATURES)


# --------------------------------------------------------------------------------------
# Email features
# --------------------------------------------------------------------------------------


def _decode_email_part(part: Any) -> str:
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return str(content)
    except Exception:  # noqa: BLE001 - malformed MIME must not crash extraction
        try:
            payload = part.get_payload(decode=True)
        except Exception:  # noqa: BLE001
            payload = None
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                return payload.decode(charset, errors="replace")
            except (LookupError, UnicodeDecodeError):
                return payload.decode("utf-8", errors="replace")
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""


def _strip_html(html_text: str) -> str:
    without_scripts = _HTML_SCRIPT_STYLE_RE.sub(" ", html_text)
    without_tags = _HTML_TAG_RE.sub(" ", without_scripts)
    return _collapse_whitespace(_html.unescape(without_tags))


def _normalise_email(artifact: Any) -> dict[str, Any]:
    """Return structured email fields from a raw RFC 5322 string or a mapping."""
    result: dict[str, Any] = {
        "subject": "",
        "body_text": "",
        "html": "",
        "from": "",
        "reply_to": "",
        "return_path": "",
        "to": "",
        "auth_results": "",
        "attachments": [],
        "raw_length": 0,
    }
    if isinstance(artifact, Mapping):
        def _get(*keys: str) -> str:
            for key in keys:
                value = artifact.get(key)
                if value is not None:
                    if not isinstance(value, str):
                        raise TypeError(f"email mapping field {key!r} must be a string")
                    return value
            return ""

        subject = _get("subject")
        body_text = _get("body_text", "body", "text")
        html_text = _get("html", "body_html")
        attachments_raw = artifact.get("attachments") or []
        attachments = [str(a) for a in attachments_raw] if isinstance(attachments_raw, Iterable) and not isinstance(attachments_raw, (str, bytes)) else []
        result.update({
            "subject": subject[:10_000],
            "body_text": body_text[:MAX_EMAIL_BODY_CHARS],
            "html": html_text[:MAX_EMAIL_BODY_CHARS],
            "from": _get("from", "from_"),
            "reply_to": _get("reply_to", "reply-to"),
            "return_path": _get("return_path", "return-path"),
            "to": _get("to", "recipients"),
            "auth_results": _get("authentication_results", "authentication-results", "auth_results"),
            "attachments": attachments[:200],
            "raw_length": len(subject) + len(body_text) + len(html_text),
        })
        return result

    if not isinstance(artifact, str):
        raise TypeError(f"email artifact must be a string or mapping, got {type(artifact).__name__}")
    raw = artifact[:MAX_EMAIL_INPUT_CHARS]
    result["raw_length"] = len(raw)
    try:
        message = EmailParser(policy=email_policy.default).parsestr(raw)
    except Exception:  # noqa: BLE001 - unparseable email still yields lexical features
        result["body_text"] = raw[:MAX_EMAIL_BODY_CHARS]
        return result

    def _header(name: str) -> str:
        try:
            value = message.get(name)
        except Exception:  # noqa: BLE001
            return ""
        if value is None:
            return ""
        try:
            return str(value).strip()
        except Exception:  # noqa: BLE001
            return ""

    result["subject"] = _header("Subject")[:10_000]
    result["from"] = _header("From")
    result["reply_to"] = _header("Reply-To")
    result["return_path"] = _header("Return-Path")
    result["to"] = _header("To")
    result["auth_results"] = _header("Authentication-Results")

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []
    try:
        parts = list(message.walk())
    except Exception:  # noqa: BLE001
        parts = [message]
    for part in parts:
        try:
            if part.is_multipart():
                continue
            content_type = part.get_content_type()
            filename = part.get_filename()
            disposition = part.get_content_disposition()
            if filename or disposition == "attachment":
                attachments.append(str(filename) if filename else "unnamed")
                continue
            if content_type == "text/plain":
                plain_parts.append(_decode_email_part(part))
            elif content_type == "text/html":
                html_parts.append(_decode_email_part(part))
        except Exception:  # noqa: BLE001 - skip malformed parts deterministically
            continue
    if not plain_parts and not html_parts and not attachments:
        # Non-MIME or unknown content type: treat decoded body as plain text.
        body = _decode_email_part(message)
        if message.get_content_type() == "text/html":
            html_parts.append(body)
        else:
            plain_parts.append(body)

    plain_text = "\n".join(plain_parts)[:MAX_EMAIL_BODY_CHARS]
    html_text = "\n".join(html_parts)[:MAX_EMAIL_BODY_CHARS]
    if not plain_text and html_text:
        plain_text = _strip_html(html_text)[:MAX_EMAIL_BODY_CHARS]
    result["body_text"] = plain_text
    result["html"] = html_text
    result["attachments"] = attachments[:200]
    return result


def _parse_addresses(header_value: str) -> list[tuple[str, str]]:
    if not header_value:
        return []
    try:
        pairs = getaddresses([header_value])
    except Exception:  # noqa: BLE001
        return []
    cleaned: list[tuple[str, str]] = []
    for display, address in pairs:
        address = (address or "").strip()
        display = (display or "").strip()
        if address or display:
            cleaned.append((display, address))
    return cleaned


def _address_domain(address: str) -> str:
    address = address.strip().strip("<>").strip()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().rstrip(">")


def _match_auth_result(auth_text: str, mechanism: str) -> str | None:
    match = re.search(rf"(?<![a-z0-9]){re.escape(mechanism)}\s*=\s*([a-z]+)", auth_text)
    return match.group(1) if match else None


def extract_email_features(artifact: Any) -> dict[str, float]:
    """Extract deterministic text and header-derived features from an email."""
    parsed = _normalise_email(artifact)
    subject = parsed["subject"]
    body = parsed["body_text"]
    html_text = parsed["html"]
    combined = f"{subject}\n{body}"
    combined_lower = combined.lower()

    from_pairs = _parse_addresses(parsed["from"])
    from_display, from_addr = from_pairs[0] if from_pairs else ("", "")
    from_domain = _address_domain(from_addr)

    reply_pairs = _parse_addresses(parsed["reply_to"])
    reply_addr = reply_pairs[0][1] if reply_pairs else ""
    reply_domain = _address_domain(reply_addr)

    return_pairs = _parse_addresses(parsed["return_path"])
    return_addr = return_pairs[0][1] if return_pairs else ""
    return_domain = _address_domain(return_addr)

    to_pairs = _parse_addresses(parsed["to"])
    recipient_count = sum(1 for _, addr in to_pairs if addr)

    link_search_text = f"{subject}\n{body}\n{html_text}"
    links = _extract_links(link_search_text) if (body or html_text or subject) else []
    link_hosts = [_link_host(link) for link in links]
    unique_domains = {host for host in link_hosts if host}
    http_links = 0
    ip_links = 0
    short_links = 0
    susp_tld_links = 0
    for link, host in zip(links, link_hosts):
        try:
            scheme = urlsplit(link).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme == "http":
            http_links += 1
        if _is_ip_host(host):
            ip_links += 1
        if _host_matches_domain(host, SHORTENER_DOMAINS):
            short_links += 1
        labels = [label for label in host.strip(".").split(".") if label]
        if labels and labels[-1] in SUSPICIOUS_TLDS:
            susp_tld_links += 1

    attachments = parsed["attachments"]
    suspicious_attachments = sum(
        1 for name in attachments if name.lower().rsplit(".", 1)[-1] in SUSPICIOUS_ATTACHMENT_EXTENSIONS
    )

    auth_lower = parsed["auth_results"].lower()
    spf = _match_auth_result(auth_lower, "spf")
    dkim = _match_auth_result(auth_lower, "dkim")
    dmarc = _match_auth_result(auth_lower, "dmarc")

    display_tokens = Counter(_tokens(from_display.lower()))
    display_brand = sum(display_tokens[brand] for brand in URL_BRAND_WORDS if display_tokens[brand])

    from_reply_mismatch = 1.0 if (from_domain and reply_domain and from_domain != reply_domain) else 0.0
    from_return_mismatch = 1.0 if (from_domain and return_domain and from_domain != return_domain) else 0.0

    features: dict[str, float] = {
        "subject_length": float(len(subject)),
        "body_length": float(len(body)),
        "body_word_count": float(len(body.split())),
        "has_html": 1.0 if html_text.strip() else 0.0,
        "has_html_form": 1.0 if _HTML_FORM_RE.search(html_text) else 0.0,
        "has_html_script": 1.0 if _HTML_SCRIPT_RE.search(html_text) else 0.0,
        "num_links": float(len(links)),
        "num_unique_link_domains": float(len(unique_domains)),
        "num_http_links": float(http_links),
        "num_ip_literal_links": float(ip_links),
        "num_shortened_links": float(short_links),
        "num_suspicious_tld_links": float(susp_tld_links),
        "num_attachments": float(len(attachments)),
        "num_suspicious_attachments": float(suspicious_attachments),
        "uppercase_ratio_subject": _uppercase_ratio(subject),
        "uppercase_ratio_body": _uppercase_ratio(body),
        "digit_ratio_subject": _digit_ratio(subject),
        "digit_ratio_body": _digit_ratio(body),
        "exclamation_count": float(combined.count("!")),
        "question_count": float(combined.count("?")),
        "currency_symbol_count": _count_currency(combined_lower),
        "non_ascii_ratio": _non_ascii_ratio(combined),
        "urgency_keyword_count": _count_phrases(combined_lower, EMAIL_URGENCY_PHRASES),
        "credential_keyword_count": _count_phrases(combined_lower, EMAIL_CREDENTIAL_PHRASES),
        "payment_keyword_count": _count_phrases(combined_lower, EMAIL_PAYMENT_PHRASES),
        "threat_keyword_count": _count_phrases(combined_lower, EMAIL_THREAT_PHRASES),
        "account_keyword_count": _count_phrases(combined_lower, EMAIL_ACCOUNT_PHRASES),
        "greeting_keyword_count": _count_phrases(combined_lower, EMAIL_GREETING_PHRASES),
        "from_has_display_name": 1.0 if from_display else 0.0,
        "from_is_freemail": 1.0 if from_domain in FREEMAIL_DOMAINS else 0.0,
        "display_name_has_brand": float(display_brand),
        "from_reply_to_mismatch": from_reply_mismatch,
        "from_return_path_mismatch": from_return_mismatch,
        "num_recipients": float(recipient_count),
        "has_auth_results": 1.0 if parsed["auth_results"] else 0.0,
        "auth_spf_fail": 1.0 if spf in {"fail", "softfail"} else 0.0,
        "auth_dkim_fail": 1.0 if dkim == "fail" else 0.0,
        "auth_dmarc_fail": 1.0 if dmarc == "fail" else 0.0,
    }
    return _ordered(features, EMAIL_FEATURES)


# --------------------------------------------------------------------------------------
# Message features
# --------------------------------------------------------------------------------------


def _normalise_message(artifact: Any) -> str:
    raw = _extract_first_string(artifact, ("text", "message", "body", "artifact", "value"), field_name="message")
    return _collapse_whitespace(_normalise_unicode(raw))[:MAX_MESSAGE_INPUT_CHARS]


def _devanagari_count(text: str) -> int:
    return sum(1 for ch in text if "\u0900" <= ch <= "\u097f")


def _heuristic_language_hint(text: str) -> str:
    """Transparent script/lexical heuristic returning en|hi|mr|mixed|other|unknown.

    This is NOT a trained language identifier. Latin script -> ``en``; pure Devanagari
    is split into ``hi``/``mr`` using small distinct marker lists; messages containing
    both Latin and Devanagari letters are ``mixed`` (code-mixed); other scripts are
    ``other``; text with no letters is ``unknown``. Unknown/other language hints are
    treated as out-of-scope by the OOD detector for message models.
    """
    if not text:
        return "unknown"
    latin = sum(1 for ch in text if ch.isascii() and ch.isalpha())
    devanagari_chars = _devanagari_count(text)
    # count only Devanagari letters (exclude digits, danda, matras as standalone)
    dev_letters = sum(1 for ch in text if "\u0900" <= ch <= "\u097f" and unicodedata.category(ch).startswith("L"))
    other_letters = 0
    for ch in text:
        if ch.isascii():
            continue
        if "\u0900" <= ch <= "\u097f":
            continue
        if ch.isalpha():
            other_letters += 1
    total_letters = latin + dev_letters + other_letters
    if total_letters == 0:
        return "unknown"
    if other_letters / total_letters > 0.2:
        return "other"
    if latin > 0 and dev_letters > 0:
        latin_share = latin / (latin + dev_letters)
        dev_share = dev_letters / (latin + dev_letters)
        if latin_share >= 0.1 and dev_share >= 0.1:
            return "mixed"
        return "en" if latin > dev_letters else _devanagari_variant(text)
    if latin > 0:
        return "en"
    if devanagari_chars > 0 and dev_letters > 0:
        return _devanagari_variant(text)
    return "unknown"


def _devanagari_variant(text: str) -> str:
    lower = text.lower()
    hindi_hits = sum(_count_phrase(lower, marker) for marker in _HINDI_MARKERS)
    marathi_hits = sum(_count_phrase(lower, marker) for marker in _MARATHI_MARKERS)
    if marathi_hits > hindi_hits:
        return "mr"
    return "hi"


def extract_message_features(artifact: Any) -> dict[str, float]:
    """Extract deterministic text features from an SMS/chat message."""
    text = _normalise_message(artifact)
    lower = text.lower()
    links = _extract_links(text)
    link_hosts = [_link_host(link) for link in links]
    unique_domains = {host for host in link_hosts if host}
    short_links = sum(1 for host in link_hosts if _host_matches_domain(host, SHORTENER_DOMAINS))
    ip_links = sum(1 for host in link_hosts if _is_ip_host(host))

    letters = sum(1 for ch in text if ch.isalpha())
    uppercase = sum(1 for ch in text if ch.isupper())
    devanagari_chars = _devanagari_count(text)
    devanagari_letters = sum(
        1 for ch in text if "\u0900" <= ch <= "\u097f" and unicodedata.category(ch).startswith("L")
    )
    tokens = _tokens(lower)
    token_set = set(tokens)

    features: dict[str, float] = {
        "text_length": float(len(text)),
        "word_count": float(len(text.split())),
        "digit_ratio": _digit_ratio(text),
        "uppercase_ratio": _ratio(uppercase, letters),
        "non_ascii_ratio": _non_ascii_ratio(text),
        "has_devanagari": 1.0 if devanagari_chars > 0 else 0.0,
        "devanagari_ratio": _ratio(devanagari_letters, letters),
        "exclamation_count": float(text.count("!")),
        "question_count": float(text.count("?")),
        "currency_symbol_count": _count_currency(lower),
        "num_links": float(len(links)),
        "num_unique_link_domains": float(len(unique_domains)),
        "num_shortened_links": float(short_links),
        "num_ip_literal_links": float(ip_links),
        "has_upi_mention": 1.0 if "upi" in token_set else 0.0,
        "has_upi_link": 1.0 if _UPI_LINK_RE.search(text) else 0.0,
        "num_phone_numbers": float(len(_PHONE_RE.findall(text))),
        "urgency_keyword_count": _count_phrases(lower, MESSAGE_URGENCY_PHRASES),
        "credential_keyword_count": _count_phrases(lower, MESSAGE_CREDENTIAL_PHRASES),
        "payment_keyword_count": _count_phrases(lower, MESSAGE_PAYMENT_PHRASES),
        "kyc_keyword_count": _count_phrases(lower, MESSAGE_KYC_PHRASES),
        "delivery_keyword_count": _count_phrases(lower, MESSAGE_DELIVERY_PHRASES),
        "threat_keyword_count": _count_phrases(lower, MESSAGE_THREAT_PHRASES),
        "authority_keyword_count": _count_phrases(lower, MESSAGE_AUTHORITY_PHRASES),
    }
    return _ordered(features, MESSAGE_FEATURES)


# --------------------------------------------------------------------------------------
# Unified API
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ExtractedArtifact:
    """Numeric features plus text view and hints used by the ML pipeline."""

    artifact_type: str
    feature_schema_version: str
    features: dict[str, float]
    feature_vector: list[float]
    model_text: str
    language_hint: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_type": self.artifact_type,
            "feature_schema_version": self.feature_schema_version,
            "features": dict(self.features),
            "feature_vector": list(self.feature_vector),
            "model_text": self.model_text,
            "language_hint": self.language_hint,
        }


def _ordered(features: Mapping[str, float], specs: Sequence[FeatureSpec]) -> dict[str, float]:
    ordered: dict[str, float] = {}
    for spec in specs:
        if spec.name not in features:
            raise RuntimeError(f"feature extractor omitted required feature {spec.name!r}")
        value = features[spec.name]
        if value is None or not math.isfinite(float(value)):
            value = 0.0
        ordered[spec.name] = float(value)
    return ordered


def email_model_text(artifact: Any) -> str:
    """Text view for TF-IDF models: subject + plain-text body (HTML stripped)."""
    parsed = _normalise_email(artifact)
    text = f"{parsed['subject']}\n{parsed['body_text']}"
    return _collapse_whitespace(_normalise_unicode(text))[:MAX_MODEL_TEXT_CHARS]


def message_model_text(artifact: Any) -> str:
    """Text view for TF-IDF models: normalised message text."""
    return _normalise_message(artifact)[:MAX_MODEL_TEXT_CHARS]


def url_model_text(artifact: Any) -> str:
    """Text view for URL artifacts (not used by the baseline URL model's TF-IDF)."""
    return _normalise_url(artifact)


def artifact_digest(artifact_type: str, artifact: Any) -> str:
    """Stable SHA-256 of the canonical artifact content, used for deduplication."""
    art_type = normalize_artifact_type(artifact_type)
    if art_type == "url":
        canonical = _normalise_url(artifact)
    elif art_type == "message":
        canonical = _normalise_message(artifact)
    else:
        normalised = _normalise_email(artifact)
        canonical = json.dumps(
            {
                "subject": normalised["subject"],
                "body_text": normalised["body_text"],
                "html": normalised["html"],
                "from": normalised["from"],
                "reply_to": normalised["reply_to"],
                "return_path": normalised["return_path"],
                "to": normalised["to"],
                "attachments": normalised["attachments"],
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def extract(artifact_type: str, artifact: Any) -> ExtractedArtifact:
    """Extract numeric features, text view and hints for one artifact."""
    art_type = normalize_artifact_type(artifact_type)
    if art_type == "url":
        features = extract_url_features(artifact)
        text = url_model_text(artifact)[:MAX_MODEL_TEXT_CHARS]
        language_hint = None
    elif art_type == "email":
        features = extract_email_features(artifact)
        text = email_model_text(artifact)
        language_hint = None
    else:
        features = extract_message_features(artifact)
        text = message_model_text(artifact)
        language_hint = _heuristic_language_hint(_normalise_message(artifact))
    names = [spec.name for spec in FEATURE_SCHEMAS[art_type]]
    vector = [features[name] for name in names]
    return ExtractedArtifact(
        artifact_type=art_type,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        features=features,
        feature_vector=vector,
        model_text=text,
        language_hint=language_hint,
    )


def extract_features(artifact_type: str, artifact: Any) -> dict[str, float]:
    """Convenience wrapper returning only the ordered numeric feature dict."""
    return extract(artifact_type, artifact).features


def extract_feature_vector(artifact_type: str, artifact: Any) -> list[float]:
    """Convenience wrapper returning only the ordered numeric feature list."""
    return extract(artifact_type, artifact).feature_vector


def language_hint_for(artifact_type: str, artifact: Any) -> str | None:
    """Return the heuristic language hint (message artifacts only)."""
    art_type = normalize_artifact_type(artifact_type)
    if art_type != "message":
        return None
    return _heuristic_language_hint(_normalise_message(artifact))


def allowed_language_hints() -> frozenset[str]:
    """Language hints considered in-scope for message models (en/hi/mr + code-mixed)."""
    return frozenset({"en", "hi", "mr", "mixed"})


__all__ = [
    "ARTIFACT_TYPE_ALIASES",
    "ExtractedArtifact",
    "FEATURE_SCHEMAS",
    "FEATURE_SCHEMA_VERSION",
    "FeatureSpec",
    "LEXICON_VERSION",
    "SUPPORTED_ARTIFACT_TYPES",
    "allowed_language_hints",
    "artifact_digest",
    "email_model_text",
    "extract",
    "extract_email_features",
    "extract_feature_vector",
    "extract_features",
    "extract_message_features",
    "extract_url_features",
    "feature_names",
    "feature_schema",
    "feature_schema_document",
    "language_hint_for",
    "message_model_text",
    "normalize_artifact_type",
    "url_model_text",
]
