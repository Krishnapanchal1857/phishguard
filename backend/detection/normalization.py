"""Shared canonicalization, indicator and finding helpers for detection modules.

Pure stdlib + pydantic. Optional ``tldextract`` is used strictly offline (bundled
Public Suffix List snapshot, no network requests).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit

from schemas.detection import ExtractedIndicator, Finding

from detection import constants as C

try:  # optional dependency; never triggers a network fetch
    import tldextract as _tldextract

    _TLD_EXTRACTOR = _tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:  # pragma: no cover - exercised only when dependency missing
    _TLD_EXTRACTOR = None

MAX_URL_LENGTH = 8192
MAX_INPUT_TEXT = 5000

_CC_SECOND_LEVEL = frozenset(
    {
        "co", "com", "net", "org", "gov", "ac", "edu", "res", "nic", "mil", "sch", "or", "ne",
        "go", "gob", "gouv", "lg", "ed", "firm", "gen", "ind", "web",
    }
)

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_SPACE_RE = re.compile(r"\s+")

_SUPPORTED_SCHEMES = frozenset({"http", "https"})
_NON_HIERARCHICAL_SCHEMES = frozenset(
    {
        "javascript", "data", "mailto", "tel", "file", "vbscript", "blob", "ftp", "ftps",
        "about", "chrome", "ws", "wss", "sms", "upi", "intent", "magnet", "bitcoin",
    }
)


class UnsupportedSchemeError(ValueError):
    """Raised when a URL uses a scheme the analyzer refuses to process."""

    def __init__(self, scheme: str) -> None:
        self.scheme = scheme
        super().__init__(f"unsupported URL scheme: {scheme}")


class InvalidURLError(ValueError):
    """Raised when input is not a parseable http(s) URL or domain."""


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def normalize_unicode(text: str) -> str:
    """NFKC normalization for analysis only (never mutate stored evidence)."""
    return unicodedata.normalize("NFKC", text)


def strip_control_chars(text: str) -> str:
    return _CONTROL_RE.sub("", text)


def bounded_excerpt(text: str, limit: int = 300) -> str:
    """Single-line, control-stripped, bounded excerpt for payloads/normalized artifacts."""
    cleaned = _CONTROL_RE.sub(" ", text)
    cleaned = _SPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 1)].rstrip() + "…"


def safe_filename(filename: str | None, limit: int = 255) -> str | None:
    if filename is None:
        return None
    cleaned = strip_control_chars(str(filename)).replace("\\", "/").split("/")[-1].strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def sanitize_for_display(value: str, limit: int = 200) -> str:
    return bounded_excerpt(value, limit)


# ---------------------------------------------------------------------------
# Finding / indicator builders
# ---------------------------------------------------------------------------


def positive_finding(
    *,
    category: str,
    severity: float,
    reliability: float,
    source_name: str,
    title: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    evidence_type: str = "rule_match",
    freshness: float = C.DEFAULT_FRESHNESS,
    source_reported_at: Any = None,
) -> Finding:
    return Finding(
        category=category,
        severity=severity,
        reliability=reliability,
        freshness=freshness,
        source_name=source_name,
        title=title,
        summary=summary,
        evidence_type=evidence_type,
        payload=payload or {},
        is_positive=True,
        is_clean_check=False,
        is_coverage_gap=False,
        source_reported_at=source_reported_at,
    )


def clean_finding(
    *,
    category: str,
    reliability: float,
    source_name: str,
    title: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    evidence_type: str = "rule_match",
    freshness: float = C.DEFAULT_FRESHNESS,
) -> Finding:
    return Finding(
        category=category,
        severity=0.0,
        reliability=reliability,
        freshness=freshness,
        source_name=source_name,
        title=title,
        summary=summary,
        evidence_type=evidence_type,
        payload=payload or {},
        is_positive=False,
        is_clean_check=True,
        is_coverage_gap=False,
    )


def gap_finding(
    *,
    category: str,
    reliability: float,
    source_name: str,
    title: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    freshness: float = C.DEFAULT_FRESHNESS,
) -> Finding:
    """Coverage gap: severity is always 0 and never contributes to risk presence."""
    return Finding(
        category=category,
        severity=0.0,
        reliability=reliability,
        freshness=freshness,
        source_name=source_name,
        title=title,
        summary=summary,
        evidence_type="coverage_gap",
        payload=payload or {},
        is_positive=False,
        is_clean_check=False,
        is_coverage_gap=True,
    )


def make_indicator(indicator_type: str, value: str, display_value: str | None = None) -> ExtractedIndicator:
    return ExtractedIndicator(
        indicator_type=indicator_type,
        value=value,
        display_value=display_value if display_value is not None else value,
    )


def dedupe_indicators(indicators: Iterable[ExtractedIndicator]) -> list[ExtractedIndicator]:
    seen: set[tuple[str, str]] = set()
    out: list[ExtractedIndicator] = []
    for indicator in indicators:
        key = (indicator.indicator_type, indicator.value.lower() if indicator.indicator_type != "file_hash" else indicator.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(indicator)
    return out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# URL defanging / canonicalization
# ---------------------------------------------------------------------------

_DEFANG_DOT_RE = re.compile(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", re.IGNORECASE)
_DEFANG_COLON_RE = re.compile(r"[\[\(\{]\s*(?::|colon)\s*[\]\)\}]", re.IGNORECASE)
_DEFANG_SLASH_RE = re.compile(r"[\[\(\{]\s*/\s*[\]\)\}]")
_DEFANG_AT_RE = re.compile(r"[\[\(\{]\s*@\s*[\]\)\}]")
_DEFANG_HXXP_RE = re.compile(r"^hxxp(s)?(?=\s*(?::|\[|\(|\{))", re.IGNORECASE)
_DEFANG_HXXP_BARE_RE = re.compile(r"^hxxp(s)?(?=\s*//)", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):(.*)$", re.DOTALL)


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    defanged: bool
    scheme: str
    scheme_inferred: bool
    hostname_unicode: str
    hostname_ascii: str
    port: int | None
    port_explicit: bool
    has_userinfo: bool
    password_present: bool
    path: str
    query: str
    fragment_present: bool
    registrable_domain: str | None
    subdomain: str
    subdomain_depth: int
    tld: str | None
    is_ip: bool
    ip_version: int | None
    is_private_ip: bool
    host_labels: tuple[str, ...]
    canonical_url: str  # credentials and fragment removed, ASCII host
    unicode_url: str  # credentials and fragment removed, Unicode host (display)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "scheme_inferred": self.scheme_inferred,
            "defanged_input": self.defanged,
            "canonical_url": self.canonical_url,
            "display_url": self.unicode_url,
            "hostname": self.hostname_ascii,
            "hostname_unicode": self.hostname_unicode if self.hostname_unicode != self.hostname_ascii else None,
            "registrable_domain": self.registrable_domain,
            "subdomain": self.subdomain or None,
            "subdomain_depth": self.subdomain_depth,
            "tld": self.tld,
            "port": self.port,
            "port_explicit": self.port_explicit,
            "has_userinfo": self.has_userinfo,
            "password_present": self.password_present,
            "path": self.path,
            "query": self.query,
            "fragment_present": self.fragment_present,
            "is_ip_literal": self.is_ip,
            "ip_version": self.ip_version,
            "private_or_reserved_ip": self.is_private_ip,
            "host_label_count": len(self.host_labels),
        }


def _is_ip_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.strip("[]")
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _fallback_registrable(labels: list[str]) -> tuple[str | None, str]:
    """Heuristic registrable domain when tldextract is unavailable: (registrable, suffix)."""
    if len(labels) < 2:
        return (labels[0] if labels else None), ""
    if len(labels) >= 3 and labels[-2] in _CC_SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:]), ".".join(labels[-2:])
    return ".".join(labels[-2:]), labels[-1]


def split_hostname(hostname_ascii: str) -> tuple[str | None, str, str]:
    """Return (registrable_domain, subdomain, suffix) without network access."""
    host = hostname_ascii.rstrip(".").lower()
    if not host:
        return None, "", ""
    labels = host.split(".")
    if _TLD_EXTRACTOR is not None:
        try:
            ext = _TLD_EXTRACTOR(host)
            registered = ext.top_domain_under_public_suffix if hasattr(ext, "top_domain_under_public_suffix") else (
                f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else None
            )
            suffix = ext.suffix or ""
            subdomain = ext.subdomain or ""
            if registered:
                return registered, subdomain, suffix
        except Exception:
            pass
    registrable, suffix = _fallback_registrable(labels)
    if not registrable:
        return None, "", ""
    if host == registrable or host.endswith("." + registrable) is False:
        subdomain = ""
    else:
        subdomain = host[: -(len(registrable) + 1)]
    return registrable, subdomain, suffix


def _preprocess_url_input(raw_url: str) -> tuple[str, bool]:
    """Return (scheme-bearing URL candidate, was_defanged)."""
    if not isinstance(raw_url, str):
        raise InvalidURLError("URL must be a string")
    text = raw_url.strip()
    if not text:
        raise InvalidURLError("URL is empty")
    if len(text) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters")
    if text.startswith("<") and text.endswith(">"):
        text = text[1:-1].strip()
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        text = text[1:-1].strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise InvalidURLError("URL contains control characters")
    if _SPACE_RE.search(text):
        raise InvalidURLError("URL contains whitespace and is not a single URL")

    defanged = False
    candidate = text
    new = _DEFANG_DOT_RE.sub(".", candidate)
    if new != candidate:
        defanged = True
    candidate = new
    new = _DEFANG_COLON_RE.sub(":", candidate)
    if new != candidate:
        defanged = True
    candidate = new
    new = _DEFANG_SLASH_RE.sub("/", candidate)
    if new != candidate:
        defanged = True
    candidate = new
    new = _DEFANG_AT_RE.sub("@", candidate)
    if new != candidate:
        defanged = True
    candidate = new
    new = _DEFANG_HXXP_RE.sub(lambda m: "https" if m.group(1) else "http", candidate)
    if new != candidate:
        defanged = True
    candidate = new
    new = _DEFANG_HXXP_BARE_RE.sub(lambda m: "https" if m.group(1) else "http", candidate)
    if new != candidate:
        defanged = True
    candidate = new

    if candidate.startswith("//"):
        return "https:" + candidate, True

    if "://" in candidate:
        scheme = candidate.split("://", 1)[0].strip().lower()
        if scheme not in _SUPPORTED_SCHEMES:
            raise UnsupportedSchemeError(scheme or "unknown")
        return candidate, defanged

    match = _SCHEME_PREFIX_RE.match(candidate)
    if match:
        prefix = match.group(1).lower()
        rest = match.group(2)
        if prefix in _SUPPORTED_SCHEMES:
            # Tolerate "http:example.com/path" (malformed but parseable) as inferred scheme.
            if rest.startswith("//"):
                return candidate, defanged
            return f"{prefix}://{rest.lstrip('/')}", True
        if prefix in _NON_HIERARCHICAL_SCHEMES or "." not in prefix:
            raise UnsupportedSchemeError(prefix)
        # otherwise prefix:rest is domain:port (e.g. example.com:8080/path)
    if "." not in candidate.split("/", 1)[0].split(":", 1)[0] and not candidate.lower().startswith("localhost"):
        raise InvalidURLError("Input does not look like an http(s) URL or domain name")
    return "http://" + candidate, True


def parse_url(raw_url: str) -> ParsedURL:
    """Safely canonicalize a (possibly defanged/scheme-less) http(s) URL.

    Never performs network I/O. Credentials are detected and removed from all output
    URLs. Raises InvalidURLError / UnsupportedSchemeError (both ValueError subclasses).
    """
    candidate, pre_defanged = _preprocess_url_input(raw_url)
    try:
        split: SplitResult = urlsplit(candidate)
    except ValueError as exc:
        raise InvalidURLError(f"URL could not be parsed: {exc}") from exc
    scheme = (split.scheme or "").lower()
    if scheme not in _SUPPORTED_SCHEMES:
        raise UnsupportedSchemeError(scheme or "unknown")
    try:
        hostname_raw = split.hostname
    except ValueError as exc:
        raise InvalidURLError(f"URL host is invalid: {exc}") from exc
    if not hostname_raw:
        raise InvalidURLError("URL has no hostname")
    hostname_unicode = hostname_raw.rstrip(".").lower()
    if not hostname_unicode or any(ch.isspace() for ch in hostname_unicode):
        raise InvalidURLError("URL hostname is empty or invalid")
    if "\\" in split.netloc:
        raise InvalidURLError("URL contains backslashes in the authority")

    ip_obj = _is_ip_host(hostname_unicode)
    if ip_obj is not None:
        hostname_ascii = str(ip_obj)
    else:
        try:
            hostname_ascii = hostname_unicode.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError) as exc:
            raise InvalidURLError("URL hostname is not valid IDNA") from exc

    try:
        port = split.port
    except ValueError as exc:
        raise InvalidURLError(f"URL port is invalid: {exc}") from exc
    if port is not None and not (0 < port < 65536):
        raise InvalidURLError("URL port is out of range")

    netloc = split.netloc
    userinfo, at_sign, hostport = netloc.rpartition("@")
    has_userinfo = bool(at_sign)
    password_present = bool(has_userinfo and ":" in userinfo)
    # explicit port detection (host IPv6 bracket aware)
    port_explicit = False
    hostport_no_brackets = hostport
    if hostport.startswith("["):
        port_explicit = "]:" in hostport
    else:
        hostport_no_brackets = hostport.rsplit(":", 1)[0] if ":" in hostport else hostport
        port_explicit = ":" in hostport

    host_for_netloc = f"[{hostname_ascii}]" if ip_obj is not None and ip_obj.version == 6 else hostname_ascii
    if port is not None:
        host_for_netloc_ascii = f"{host_for_netloc}:{port}"
        host_for_netloc_unicode = f"{'[' + hostname_unicode + ']' if ip_obj is not None and ip_obj.version == 6 else hostname_unicode}:{port}"
    else:
        host_for_netloc_ascii = host_for_netloc
        host_for_netloc_unicode = f"[{hostname_unicode}]" if ip_obj is not None and ip_obj.version == 6 else hostname_unicode

    path = split.path or "/"
    query = split.query
    fragment_present = bool(split.fragment) or "#" in candidate
    canonical_url = urlunsplit((scheme, host_for_netloc_ascii, path, query, ""))
    unicode_url = urlunsplit((scheme, host_for_netloc_unicode, path, query, ""))

    if ip_obj is not None:
        is_ip = True
        ip_version = ip_obj.version
        is_private_ip = not ip_obj.is_global
        registrable = None
        subdomain = ""
        tld = None
        labels: tuple[str, ...] = ()
        subdomain_depth = 0
    else:
        is_ip = False
        ip_version = None
        is_private_ip = False
        registrable, subdomain, tld = split_hostname(hostname_ascii)
        host_wo_reg = hostname_ascii
        labels = tuple(hostname_ascii.split("."))
        subdomain_depth = len([part for part in subdomain.split(".") if part]) if subdomain else 0
        if registrable and hostname_ascii == registrable and not subdomain:
            subdomain_depth = 0
        del host_wo_reg

    return ParsedURL(
        raw=raw_url,
        defanged=pre_defanged,
        scheme=scheme,
        scheme_inferred=pre_defanged,
        hostname_unicode=hostname_unicode,
        hostname_ascii=hostname_ascii,
        port=port,
        port_explicit=port_explicit,
        has_userinfo=has_userinfo,
        password_present=password_present,
        path=path,
        query=query,
        fragment_present=fragment_present,
        registrable_domain=registrable,
        subdomain=subdomain,
        subdomain_depth=subdomain_depth,
        tld=tld,
        is_ip=is_ip,
        ip_version=ip_version,
        is_private_ip=is_private_ip,
        host_labels=labels,
        canonical_url=canonical_url,
        unicode_url=unicode_url,
    )


def looks_like_url(text: str) -> bool:
    """Conservative check for whether a decoded string should go through the URL analyzer."""
    if not isinstance(text, str):
        return False
    s = text.strip()
    if not s or any(ch.isspace() for ch in s):
        return False
    low = s.lower()
    if low.startswith(("http://", "https://", "hxxp://", "hxxps://", "//")):
        return True
    first = s.split("/", 1)[0]
    if "@" in first:
        return False  # email address, not URL
    if "." in first:
        # domain.tld or domain.tld:port, with optional path/query
        host = first.split(":", 1)[0].split("[", 1)[0]
        labels = [label for label in host.split(".") if label]
        if len(labels) >= 2 and len(labels[-1]) >= 2 and labels[-1].isalnum():
            return True
        if low.startswith("localhost"):
            return True
    return False


def unquote_for_analysis(text: str, max_rounds: int = 2) -> str:
    """Bounded percent-decoding used only for keyword/obfuscation inspection."""
    out = text
    for _ in range(max_rounds):
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
        if len(out) > 4 * len(text) + 1024:
            break
    return out


def fold_confusables(text: str) -> str:
    """Fold common homoglyphs/digit substitutions to Latin lookalikes (analysis only)."""
    out = []
    for ch in text:
        out.append(C.CONFUSABLE_MAP.get(ch.lower(), ch.lower()))
    return "".join(out)


# ---------------------------------------------------------------------------
# Keyword / brand matching
# ---------------------------------------------------------------------------

_LATIN_TERM_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _term_pattern(term: str) -> re.Pattern[str]:
    cached = _LATIN_TERM_RE_CACHE.get(term)
    if cached is not None:
        return cached
    escaped = re.escape(term.strip().lower()).replace(r"\ ", r"\s+")
    # Word-ish boundaries for Latin/digit terms; Devanagari terms use plain substring.
    if re.search(r"[a-z0-9]", term):
        pattern = re.compile(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", re.IGNORECASE)
    else:
        pattern = re.compile(escaped, re.IGNORECASE)
    _LATIN_TERM_RE_CACHE[term] = pattern
    return pattern


def match_keyword_groups(text: str, groups: dict[str, dict[str, object]] | None = None) -> list[dict[str, Any]]:
    """Match versioned multilingual keyword packs; returns one dict per matched group."""
    groups = groups or C.KEYWORD_GROUPS
    normalized = _SPACE_RE.sub(" ", normalize_unicode(text).lower())
    results: list[dict[str, Any]] = []
    for group_name, meta in groups.items():
        matched: list[str] = []
        for term in meta["terms"]:  # type: ignore[index]
            if _term_pattern(term).search(normalized):
                matched.append(term)
                if len(matched) >= 12:
                    break
        if matched:
            results.append(
                {
                    "group": group_name,
                    "title": meta["title"],
                    "category": meta["category"],
                    "severity": float(meta["severity"]),
                    "reliability": float(meta["reliability"]),
                    "matched_terms": matched,
                }
            )
    return results


def brand_terms_in_text(text: str) -> list[str]:
    """Return brand catalogue keys mentioned in text (word-boundary, multi-word aware)."""
    normalized = _SPACE_RE.sub(" ", fold_confusables(normalize_unicode(text).lower()))
    found: list[str] = []
    for brand in C.BRAND_DOMAINS:
        if " " in brand:
            if brand in normalized:
                found.append(brand)
        else:
            if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", normalized):
                found.append(brand)
    return found


def is_official_brand_domain(brand: str, registrable_domain: str | None) -> bool:
    if not registrable_domain:
        return False
    return registrable_domain.lower() in C.BRAND_DOMAINS.get(brand, frozenset())


def hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


__all__ = [
    "InvalidURLError",
    "ParsedURL",
    "UnsupportedSchemeError",
    "bounded_excerpt",
    "brand_terms_in_text",
    "clean_finding",
    "dedupe_indicators",
    "fold_confusables",
    "gap_finding",
    "hash_text",
    "is_official_brand_domain",
    "looks_like_url",
    "make_indicator",
    "match_keyword_groups",
    "normalize_unicode",
    "parse_url",
    "positive_finding",
    "safe_filename",
    "sanitize_for_display",
    "sha256_hex",
    "split_hostname",
    "strip_control_chars",
    "unquote_for_analysis",
]
