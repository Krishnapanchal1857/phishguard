"""Shared threat-intelligence contracts and indicator normalization helpers.

Owned by the intelligence-sandbox workstream. Adapters return :class:`ProviderResult`
only; provider-specific payloads never leak beyond ``details``.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

IndicatorType = Literal["url", "domain", "ip", "file_hash", "email", "phone", "upi"]

Verdict = Literal[
    "malicious",
    "suspicious",
    "clean",
    "unknown",
    "not_configured",
    "error",
    "rate_limited",
]

INDICATOR_TYPES: tuple[str, ...] = (
    "url",
    "domain",
    "ip",
    "file_hash",
    "email",
    "phone",
    "upi",
)

VERDICTS: tuple[str, ...] = (
    "malicious",
    "suspicious",
    "clean",
    "unknown",
    "not_configured",
    "error",
    "rate_limited",
)

# Only authoritative provider answers are cacheable (and only for a bounded TTL).
CACHEABLE_VERDICTS: frozenset[str] = frozenset({"malicious", "suspicious", "clean", "unknown"})
SUCCESS_VERDICTS: frozenset[str] = frozenset({"malicious", "suspicious", "clean", "unknown"})
FAILURE_VERDICTS: frozenset[str] = frozenset({"not_configured", "error", "rate_limited"})

INDICATOR_TYPE_ALIASES: dict[str, str] = {
    "url": "url",
    "uri": "url",
    "link": "url",
    "domain": "domain",
    "hostname": "domain",
    "host": "domain",
    "fqdn": "domain",
    "ip": "ip",
    "ip_address": "ip",
    "ipaddress": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "file_hash": "file_hash",
    "filehash": "file_hash",
    "hash": "file_hash",
    "sha256": "file_hash",
    "sha1": "file_hash",
    "md5": "file_hash",
    "email": "email",
    "email_address": "email",
    "phone": "phone",
    "phone_number": "phone",
    "upi": "upi",
    "upi_id": "upi",
    "upi_vpa": "upi",
}


def utcnow() -> datetime:
    """Timezone-aware UTC clock (single seam for tests)."""
    return datetime.now(timezone.utc)


def canonical_indicator_type(indicator_type: str) -> IndicatorType:
    """Map contract aliases (``email_address``, ``phone_number``, ``upi_id``...) to canon."""
    key = str(indicator_type or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapped = INDICATOR_TYPE_ALIASES.get(key)
    if mapped is None:
        raise ValueError(f"unsupported indicator type: {indicator_type!r}")
    return mapped  # type: ignore[return-value]


class NormalizedIndicator(BaseModel):
    """Canonical indicator handed to provider adapters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator_type: IndicatorType
    value: str = Field(min_length=1)
    normalized: str = Field(min_length=1)


class ProviderResult(BaseModel):
    """Exact provider-adapter contract (docs/02 §9, docs/10 §2.6).

    ``not_configured`` / ``error`` / ``rate_limited`` are never converted to ``clean``.
    ``cached`` is additive metadata used by API read models (docs/05 §6).
    """

    model_config = ConfigDict(extra="forbid")

    provider_key: str
    provider_version: str
    indicator_type: str
    verdict: Verdict
    score: float | None = Field(default=None, ge=0, le=100)
    reliability_hint: float = Field(default=0.5, ge=0, le=1)
    summary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    source_url: str | None = None
    source_reported_at: datetime | None = None
    fetched_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None
    raw_ref: str | None = None
    rate_limit: dict[str, Any] | None = None
    error_code: str | None = None
    cached: bool = False

    @field_validator("details")
    @classmethod
    def _details_is_mapping(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("details must be a JSON object")
        return value

    @property
    def is_failure(self) -> bool:
        return self.verdict in FAILURE_VERDICTS

    @property
    def is_success(self) -> bool:
        return self.verdict in SUCCESS_VERDICTS


class ProviderStatus(BaseModel):
    """Registry status for one provider (safe to expose; never contains secrets)."""

    model_config = ConfigDict(extra="forbid")

    key: str
    display_name: str
    provider_version: str
    enabled: bool
    configured: bool
    status: Literal["configured", "disabled", "not_configured", "error"]
    supported_types: list[IndicatorType]
    requires_credentials: bool
    license_status: str
    license_notes: str = ""
    reliability_hint: float = Field(ge=0, le=1)
    missing_credentials: list[str] = Field(default_factory=list)
    docs_url: str | None = None
    circuit_state: str | None = None
    notes: str = ""
    cached_only: bool = False


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

_DEFANG_WORD_RE = re.compile(
    r"\[\s*(\.|dot|@|at|:)\s*\]|\(\s*(\.|dot|@|at)\s*\)|\{\s*(\.|dot|@|at)\s*\}",
    re.IGNORECASE,
)
_HXXP_RE = re.compile(r"^hxxp(s?)", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_LOCAL_PART_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~\-]{1,64}$")
_UPI_RE = re.compile(r"^[a-z0-9._\-]{2,64}@[a-z][a-z0-9]{1,32}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_FILE_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def _strip_controls(value: str) -> str:
    return "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()


def _refang(value: str) -> str:
    text = _DEFANG_WORD_RE.sub(lambda m: m.group(1) or m.group(2) or m.group(3), value)
    text = text.replace("[/]", "/").replace("[:]", ":").replace("[@]", "@")
    text = _HXXP_RE.sub(lambda m: "http" + (m.group(1) or ""), text)
    return text.strip().strip("<>\"'`").strip()


def _ascii_host(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".")
    if not host:
        raise ValueError("empty host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.compressed.lower()
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("host is not valid IDNA") from exc
    if len(ascii_host) > 253:
        raise ValueError("host exceeds 253 characters")
    if "%" in ascii_host or any(ch.isspace() for ch in ascii_host):
        raise ValueError("host contains invalid characters")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError(f"invalid host label: {label!r}")
    return ascii_host


def normalize_url(value: str) -> str:
    """Canonicalize a URL for cache keys and provider lookups.

    Refangs common ``hxxp``/``[.]`` forms, lower-cases scheme and host, IDNA-encodes
    the host, drops default ports and fragments, and requires an absolute http(s) URL.
    Userinfo is rejected (it must never reach a provider or a fetcher).
    """
    if not isinstance(value, str):
        raise ValueError("url must be a string")
    text = _strip_controls(_refang(value))
    if not text:
        raise ValueError("empty url")
    if len(text) > 8192:
        raise ValueError("url exceeds 8192 characters")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError("url contains whitespace or control characters")
    if "\\" in text:
        raise ValueError("url contains backslash")
    if not _SCHEME_RE.match(text):
        text = "http://" + text.lstrip("/")
    scheme = text.split("://", 1)[0].lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"unsupported url scheme: {scheme!r}")
    parts = urlsplit(text)
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError("url must not contain userinfo")
    host = parts.hostname
    if not host:
        raise ValueError("url has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    ascii_host = _ascii_host(host)
    if ":" in ascii_host:  # IPv6 literal
        netloc = f"[{ascii_host}]"
    else:
        netloc = ascii_host
    if port is not None and port not in (80, 443):
        netloc = f"{netloc}:{port}"
    elif port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        pass  # drop default port
    elif port is not None:
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def normalize_domain(value: str) -> str:
    """Lower-case IDNA domain; accepts a bare host or a URL and keeps only its host."""
    if not isinstance(value, str):
        raise ValueError("domain must be a string")
    text = _strip_controls(_refang(value))
    if not text:
        raise ValueError("empty domain")
    if any(ch.isspace() for ch in text):
        raise ValueError("domain contains whitespace")
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        raise ValueError("domain must not contain userinfo")
    if text.startswith("["):  # IPv6 literal is not a domain
        raise ValueError("IP literals are not domains")
    if ":" in text:
        text = text.split(":", 1)[0]
    host = _ascii_host(text)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not domains")
    if "." not in host:
        raise ValueError("domain must contain a dot")
    if host.startswith(".") or ".." in host:
        raise ValueError("invalid domain")
    return host


def normalize_ip(value: str) -> str:
    """Canonical IP string; IPv4-mapped IPv6 collapses to its IPv4 form."""
    if not isinstance(value, str):
        raise ValueError("ip must be a string")
    text = value.strip().strip("[]")
    if "%" in text:
        raise ValueError("IP zone identifiers are not accepted")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.compressed


def normalize_file_hash(value: str) -> str:
    """Lower-case hex digest; accepts md5/sha1/sha256/sha512 lengths."""
    if not isinstance(value, str):
        raise ValueError("file hash must be a string")
    text = value.strip().lower().replace(":", "").replace(" ", "")
    if not _HEX_RE.match(text) or len(text) not in _FILE_HASH_LENGTHS:
        raise ValueError("file hash must be 32/40/64/128 hex characters")
    return text


def file_hash_algorithm(value: str) -> str:
    """Return md5|sha1|sha256|sha512 for an already-validated hash."""
    normalized = normalize_file_hash(value)
    return _FILE_HASH_LENGTHS[len(normalized)]


def normalize_email(value: str) -> str:
    """Lower-case email address with an IDNA-normalized domain."""
    if not isinstance(value, str):
        raise ValueError("email must be a string")
    text = _strip_controls(_refang(value))
    if text.lower().startswith("mailto:"):
        text = text[7:]
    text = text.split("?", 1)[0].strip()
    if text.count("@") != 1:
        raise ValueError("email must contain exactly one @")
    local, domain = text.rsplit("@", 1)
    local = local.lower()
    if not _LOCAL_PART_RE.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("invalid email local part")
    return f"{local}@{normalize_domain(domain)}"


def normalize_phone(value: str) -> str:
    """Normalize a phone number to an E.164-like string.

    ``00`` prefixes become ``+``; 10-digit Indian mobile numbers (6-9) and their
    ``0``-prefixed or ``91``-prefixed forms get ``+91``. Other numbers keep their
    digits (prefixed with ``+`` only when the input carried a ``+``) because
    inferring a country code would be invented data.
    """
    if not isinstance(value, str):
        raise ValueError("phone must be a string")
    text = value.strip()
    if text.lower().startswith("tel:"):
        text = text[4:]
    if any(ch.isalpha() for ch in text):
        raise ValueError("phone contains letters")
    has_plus = False
    if text.startswith("+"):
        has_plus = True
        text = text[1:]
    elif text.startswith("00"):
        has_plus = True
        text = text[2:]
    digits = re.sub(r"[\s\-().\/]", "", text)
    if not digits.isdigit():
        raise ValueError("phone contains invalid characters")
    if has_plus:
        if digits.startswith("0"):
            digits = digits.lstrip("0")
        normalized = "+" + digits
    elif len(digits) == 10 and digits[0] in "6789":
        normalized = "+91" + digits
    elif len(digits) == 11 and digits[0] == "0" and digits[1] in "6789":
        normalized = "+91" + digits[1:]
    elif len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
        normalized = "+" + digits
    else:
        normalized = digits
    digit_count = len(normalized.lstrip("+"))
    if digit_count < 7 or digit_count > 15:
        raise ValueError("phone must contain 7-15 digits")
    return normalized


def normalize_upi(value: str) -> str:
    """Normalize a UPI VPA (``handle@psp``); accepts ``upi://pay?pa=...`` links."""
    if not isinstance(value, str):
        raise ValueError("upi id must be a string")
    text = _strip_controls(value).lower()
    if text.startswith("upi://"):
        query = parse_qs(urlsplit(text).query)
        candidates = query.get("pa") or []
        if not candidates:
            raise ValueError("UPI link has no pa parameter")
        text = candidates[0]
    text = text.strip().strip("/")
    if not _UPI_RE.match(text):
        raise ValueError("invalid UPI id (expected handle@psp)")
    return text


_NORMALIZERS = {
    "url": normalize_url,
    "domain": normalize_domain,
    "ip": normalize_ip,
    "file_hash": normalize_file_hash,
    "email": normalize_email,
    "phone": normalize_phone,
    "upi": normalize_upi,
}


def normalize_indicator(indicator_type: str, value: str) -> NormalizedIndicator:
    """Normalize any supported indicator or raise ``ValueError``."""
    canonical = canonical_indicator_type(indicator_type)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("indicator value must be a non-empty string")
    normalized = _NORMALIZERS[canonical](value)
    return NormalizedIndicator(
        indicator_type=canonical,
        value=value.strip(),
        normalized=normalized,
    )


__all__ = [
    "CACHEABLE_VERDICTS",
    "FAILURE_VERDICTS",
    "INDICATOR_TYPES",
    "IndicatorType",
    "NormalizedIndicator",
    "ProviderResult",
    "ProviderStatus",
    "SUCCESS_VERDICTS",
    "VERDICTS",
    "Verdict",
    "canonical_indicator_type",
    "file_hash_algorithm",
    "normalize_domain",
    "normalize_email",
    "normalize_file_hash",
    "normalize_indicator",
    "normalize_ip",
    "normalize_phone",
    "normalize_upi",
    "normalize_url",
    "utcnow",
]
