"""SSRF-hardened standalone URL fetcher (stdlib only).

Controls (docs/06 §4):
  * http/https only, no userinfo, strict host syntax and port allowlist (80/443 by default);
  * internal hostnames / single-label hosts rejected; IP literals (incl. decimal/octal/hex
    IPv4 forms and IPv6) parsed and checked against blocked ranges;
  * hostname resolved once through an injectable resolver; **any** non-global answer
    (private, loopback, link-local/metadata, CGNAT, multicast, reserved, documentation,
    IPv4-mapped IPv6, NAT64, 6to4, Teredo, ULA, ...) rejects the whole lookup;
  * connection is pinned to the validated IP: an ``http.client`` connection is created with
    a pre-connected socket and ``Host`` header + TLS SNI/certificate verification against
    the original hostname (no second resolution, no environment proxy);
  * manual redirect loop (max 5) re-validates every hop; a redirect to a blocked target
    returns ``ssrf_blocked`` and no body;
  * connect/total timeouts, streaming body cap (2 MB default, hard cap 5 MB),
    ``Accept-Encoding: identity``, header-size cap, safe response-header allowlist
    (``Set-Cookie``/``Authorization`` and friends are never returned), sanitized text
    excerpt, SHA-256 of captured body.

A resolver and connector can be injected, so tests never touch the network.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import inspect
import ipaddress
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable, Mapping, Protocol
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

USER_AGENT = "PhishGuard-SandboxFetcher/1.0 (defensive analysis)"
ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.1"

DEFAULT_ALLOWED_PORTS: tuple[int, ...] = (80, 443)
MAX_REDIRECTS = 5
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
DEFAULT_TOTAL_TIMEOUT = 10.0
MAX_TOTAL_TIMEOUT = 30.0
DEFAULT_CONNECT_TIMEOUT = 3.0
MAX_URL_LENGTH = 8192
MAX_HEADER_BYTES = 32 * 1024
MAX_EXCERPT_CHARS = 8192
MAX_RESPONSE_HEADERS = 30
MAX_HEADER_VALUE_CHARS = 512

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

#: Response headers that may be returned to callers (allowlist; everything else is dropped).
SAFE_RESPONSE_HEADERS = frozenset(
    {
        "content-type",
        "content-length",
        "content-encoding",
        "content-language",
        "content-disposition",
        "cache-control",
        "pragma",
        "expires",
        "last-modified",
        "etag",
        "date",
        "server",
        "location",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "strict-transport-security",
        "content-security-policy",
        "content-security-policy-report-only",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "cross-origin-embedder-policy",
        "alt-svc",
        "vary",
    }
)

TEXT_APPLICATION_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/xhtml+xml",
        "application/javascript",
        "application/x-javascript",
        "application/ld+json",
        "application/rss+xml",
        "application/atom+xml",
        "application/x-www-form-urlencoded",
    }
)

# ---------------------------------------------------------------------------
# Blocked ranges (conservative; Python's is_global/is_private plus explicit lists)
# ---------------------------------------------------------------------------

_BLOCKED_V4_NETWORKS = tuple(
    ipaddress.IPv4Network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

_BLOCKED_V6_NETWORKS = tuple(
    ipaddress.IPv6Network(net)
    for net in (
        "::/128",
        "::1/128",
        "::/96",  # IPv4-compatible (deprecated)
        "::ffff:0:0/96",  # IPv4-mapped
        "64:ff9b::/96",  # NAT64 well-known prefix
        "64:ff9b:1::/48",  # NAT64 local-use
        "100::/64",  # discard-only
        "2001::/32",  # Teredo
        "2001:2::/48",  # benchmarking
        "2001:10::/28",  # ORCHID
        "2001:20::/28",  # ORCHIDv2
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4
        "3ffe::/16",  # 6bone
        "fc00::/7",  # unique local
        "fe80::/10",  # link-local
        "fec0::/10",  # site-local (deprecated)
        "ff00::/8",  # multicast
    )
)

DEFAULT_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "broadcasthost",
    }
)

DEFAULT_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".private",
    ".svc",
    ".cluster.local",
    ".metadata.goog",
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*$", re.IGNORECASE)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CHARSET_RE = re.compile(r"charset\s*=\s*\"?([A-Za-z0-9_\-]+)", re.IGNORECASE)
_TARGET_SAFE = "/%:@!$&'()*+,;=-._~"
_QUERY_SAFE = "/%:@!$&'()*+,;=?-._~"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class FetchError(Exception):
    """Typed fetch failure carrying a stable machine-readable ``code``."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class UrlValidationError(FetchError):
    pass


class SsrfBlockedError(FetchError):
    def __init__(self, message: str = "destination is not a public internet address") -> None:
        super().__init__("ssrf_blocked", message)


# ---------------------------------------------------------------------------
# Models (stdlib dataclasses; schemas.sandbox mirrors these for callers)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidatedUrl:
    url: str
    scheme: str
    host: str
    port: int
    is_ip_literal: bool
    ip_literal: str | None
    target: str


@dataclass
class RedirectHop:
    url: str
    status_code: int
    location: str | None = None
    ip_address: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "location": self.location,
            "ip_address": self.ip_address,
        }


@dataclass
class TlsInfo:
    version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "cipher": self.cipher,
            "subject": self.subject,
            "issuer": self.issuer,
            "sans": list(self.sans),
            "not_before": self.not_before,
            "not_after": self.not_after,
            "verified": self.verified,
        }


@dataclass
class RawHttpResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool = False
    tls: TlsInfo | None = None
    ip_address: str | None = None


@dataclass
class FetchResult:
    success: bool
    error_code: str | None = None
    error_message: str | None = None
    requested_url: str | None = None
    final_url: str | None = None
    status_code: int | None = None
    redirects: list[RedirectHop] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    tls: TlsInfo | None = None
    body_text_excerpt: str = ""
    body_sha256: str | None = None
    body_bytes: int = 0
    truncated: bool = False
    content_type: str | None = None
    ip_address: str | None = None
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "redirects": [hop.to_dict() for hop in self.redirects],
            "headers": dict(self.headers),
            "tls": self.tls.to_dict() if self.tls is not None else None,
            "body_text_excerpt": self.body_text_excerpt,
            "body_sha256": self.body_sha256,
            "body_bytes": self.body_bytes,
            "truncated": self.truncated,
            "content_type": self.content_type,
            "ip_address": self.ip_address,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class PinnedRequest:
    scheme: str
    host: str
    ip: str
    port: int
    method: str
    target: str
    headers: dict[str, str]
    connect_timeout: float
    read_timeout: float
    max_bytes: int
    max_header_bytes: int = MAX_HEADER_BYTES


class Connector(Protocol):
    def request(self, request: PinnedRequest) -> RawHttpResponse: ...


Resolver = Callable[[str], Awaitable[list[str]] | list[str]]


# ---------------------------------------------------------------------------
# Pure validation helpers
# ---------------------------------------------------------------------------


def is_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses (conservative)."""
    if isinstance(ip, ipaddress.IPv6Address):
        # Mapped/6to4/Teredo are rejected outright to avoid family-confusion bypasses.
        if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
            return False
        if any(ip in net for net in _BLOCKED_V6_NETWORKS):
            return False
    else:
        if any(ip in net for net in _BLOCKED_V4_NETWORKS):
            return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return bool(ip.is_global)


def is_blocked_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True when ``value`` is not a valid public IP (invalid values count as blocked)."""
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]")) if isinstance(value, str) else value
    except ValueError:
        return True
    return not is_global_ip(ip)


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and legacy IPv4 notations (decimal/octal/hex/short forms)."""
    candidate = host.strip().strip("[]")
    if "%" in candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(candidate)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _normalize_port_list(ports: Iterable[int]) -> tuple[int, ...]:
    clean: set[int] = set()
    for port in ports:
        try:
            value = int(port)
        except (TypeError, ValueError):
            continue
        if 1 <= value <= 65535:
            clean.add(value)
    return tuple(sorted(clean)) or DEFAULT_ALLOWED_PORTS


def validate_url(
    url: str,
    *,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
    blocked_hostnames: Iterable[str] = DEFAULT_BLOCKED_HOSTNAMES,
    blocked_suffixes: Iterable[str] = DEFAULT_BLOCKED_SUFFIXES,
) -> ValidatedUrl:
    """Validate a URL for live fetching without performing any network I/O."""
    if not isinstance(url, str):
        raise UrlValidationError("invalid_url", "URL must be a string")
    raw = url.strip()
    if not raw:
        raise UrlValidationError("invalid_url", "URL is empty")
    if len(raw) > MAX_URL_LENGTH:
        raise UrlValidationError("invalid_url", "URL exceeds the maximum length")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw) or any(ch.isspace() for ch in raw):
        raise UrlValidationError("invalid_url", "URL contains whitespace or control characters")
    if "\\" in raw:
        raise UrlValidationError("invalid_url", "URL contains a backslash")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise UrlValidationError("invalid_url", "URL could not be parsed") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlValidationError("scheme_not_allowed", "Only http and https URLs may be fetched")
    if not parts.netloc:
        raise UrlValidationError("invalid_url", "URL has no host")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise UrlValidationError("userinfo_not_allowed", "URLs containing userinfo are rejected")
    host_raw = parts.hostname
    if not host_raw:
        raise UrlValidationError("invalid_url", "URL has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise UrlValidationError("invalid_url", "URL port is invalid") from exc
    ports_allowed = _normalize_port_list(allowed_ports)
    default_port = 443 if scheme == "https" else 80
    if port is None:
        port = default_port
    if port not in ports_allowed:
        raise UrlValidationError("port_not_allowed", "URL port is not in the sandbox allowlist")

    host = host_raw.rstrip(".")
    if not host or "%" in host:
        raise UrlValidationError("invalid_url", "URL host is invalid")
    ip = _parse_ip_literal(host)
    if ip is not None:
        if not is_global_ip(ip):
            raise SsrfBlockedError("URL host is not a public internet address")
        host_out = ip.compressed
        is_ip_literal = True
        ip_literal: str | None = host_out
    else:
        if _NUMERIC_HOST_RE.match(host):
            raise UrlValidationError("invalid_url", "Malformed numeric host")
        try:
            ascii_host = host.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError) as exc:
            raise UrlValidationError("invalid_url", "URL host is not valid IDNA") from exc
        if len(ascii_host) > 253:
            raise UrlValidationError("invalid_url", "URL host is too long")
        labels = ascii_host.split(".")
        if any(not label or len(label) > 63 or not _LABEL_RE.match(label) for label in labels):
            raise UrlValidationError("invalid_url", "URL host contains an invalid label")
        if len(labels) < 2:
            raise UrlValidationError("host_not_allowed", "Single-label hostnames are not allowed")
        blocked_names = {h.lower() for h in blocked_hostnames}
        blocked_suffixes_l = tuple(s.lower() if s.startswith(".") else "." + s.lower() for s in blocked_suffixes)
        if ascii_host in blocked_names or any(
            ascii_host == s.lstrip(".") or ascii_host.endswith(s) for s in blocked_suffixes_l
        ):
            raise UrlValidationError("host_not_allowed", "URL host is an internal or blocked hostname")
        host_out = ascii_host
        is_ip_literal = False
        ip_literal = None

    host_part = f"[{host_out}]" if ":" in host_out else host_out
    netloc = host_part if port == default_port else f"{host_part}:{port}"
    path = parts.path or "/"
    target = quote(path, safe=_TARGET_SAFE)
    if parts.query:
        target += "?" + quote(parts.query, safe=_QUERY_SAFE)
    rebuilt = urlunsplit((scheme, netloc, path, parts.query, ""))
    return ValidatedUrl(
        url=rebuilt,
        scheme=scheme,
        host=host_out,
        port=port,
        is_ip_literal=is_ip_literal,
        ip_literal=ip_literal,
        target=target,
    )


def sanitize_text(text: str, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    """Make untrusted text safe to embed in a JSON artifact: strip ANSI/control chars, cap."""
    if not text:
        return ""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CTRL_RE.sub("", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n…[truncated]"
    return cleaned


def _header_value(headers: Iterable[tuple[str, str]], name: str) -> str | None:
    wanted = name.lower()
    for key, value in headers:
        if str(key).lower() == wanted:
            return str(value)
    return None


def _safe_response_headers(raw_headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in raw_headers:
        name = str(key).strip().lower()
        if name in out or name not in SAFE_RESPONSE_HEADERS:
            continue
        cleaned = _CTRL_RE.sub("", sanitize_header_text(str(value))).strip()
        if len(cleaned) > MAX_HEADER_VALUE_CHARS:
            cleaned = cleaned[:MAX_HEADER_VALUE_CHARS] + "…"
        out[name] = cleaned
        if len(out) >= MAX_RESPONSE_HEADERS:
            break
    return out


def sanitize_header_text(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _is_text_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    mime = content_type.split(";", 1)[0].strip().lower()
    return mime.startswith("text/") or mime in TEXT_APPLICATION_TYPES


def extract_text_excerpt(body: bytes, content_type: str | None, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    """Return a bounded, control-character-sanitized text excerpt (empty for binaries)."""
    if not body:
        return ""
    if _is_text_content_type(content_type):
        charset = "utf-8"
        if content_type:
            match = _CHARSET_RE.search(content_type)
            if match:
                charset = match.group(1)
        try:
            text = body.decode(charset, errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        return sanitize_text(text, max_chars)
    if content_type:
        return ""
    # No Content-Type: only decode when the bytes are overwhelmingly printable UTF-8.
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if not text:
        return ""
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    if printable / len(text) < 0.95:
        return ""
    return sanitize_text(text, max_chars)


def redact_url(url: str | None, limit: int = 2048) -> str | None:
    """Drop any userinfo from a URL before echoing it in a result or error."""
    if not isinstance(url, str):
        return None
    text = url.strip()[:limit]
    return re.sub(r"^([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/@]*@", r"\1[redacted]@", text)


def _host_header(host: str, port: int, scheme: str) -> str:
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    return host_part if port == default_port else f"{host_part}:{port}"


# ---------------------------------------------------------------------------
# Default resolver and pinned connector
# ---------------------------------------------------------------------------


async def default_resolver(host: str) -> list[str]:
    """Resolve through the OS stub resolver (only used when no resolver is injected)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def _format_cert_name(name: Any) -> str | None:
    if not name:
        return None
    parts: list[str] = []
    try:
        for rdn in name:
            for key, value in rdn:
                if key in ("commonName", "organizationName", "organizationUnitName", "countryName"):
                    parts.append(f"{key}={value}")
    except Exception:  # noqa: BLE001
        return None
    return ", ".join(parts)[:300] if parts else None


def _extract_tls_info(tls_sock: ssl.SSLSocket) -> TlsInfo:
    cipher = tls_sock.cipher()
    version = None
    cipher_name = None
    if isinstance(cipher, tuple) and len(cipher) >= 2:
        cipher_name, version = str(cipher[0]), str(cipher[1])
    try:
        version = tls_sock.version() or version
    except Exception:  # noqa: BLE001
        pass
    cert: dict[str, Any] = {}
    try:
        cert = tls_sock.getpeercert() or {}
    except Exception:  # noqa: BLE001
        cert = {}
    sans: list[str] = []
    for kind, value in cert.get("subjectAltName", ()) or ():
        text_value = f"{kind}:{value}"
        if len(sans) < 50 and len(text_value) <= 253:
            sans.append(text_value)
    return TlsInfo(
        version=version,
        cipher=cipher_name,
        subject=_format_cert_name(cert.get("subject")),
        issuer=_format_cert_name(cert.get("issuer")),
        sans=sans,
        not_before=cert.get("notBefore"),
        not_after=cert.get("notAfter"),
        verified=True,
    )


class PinnedHttpConnector:
    """Connect to a pre-validated IP and speak HTTP/1.1 with TLS verified for the hostname."""

    def _open_socket(self, request: PinnedRequest) -> tuple[socket.socket, TlsInfo | None]:
        deadline = time.monotonic() + max(0.05, float(request.read_timeout))
        connect_timeout = max(0.05, min(float(request.connect_timeout), float(request.read_timeout)))
        try:
            raw_sock = socket.create_connection((request.ip, int(request.port)), timeout=connect_timeout)
        except (socket.timeout, TimeoutError) as exc:
            raise FetchError("timeout", "Connection timed out") from exc
        except OSError as exc:
            raise FetchError("connection_failed", f"Could not connect ({type(exc).__name__})") from exc

        if request.scheme != "https":
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raw_sock.close()
                raise FetchError("timeout", "Fetch deadline expired after connect")
            raw_sock.settimeout(remaining)
            return raw_sock, None

        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            raw_sock.settimeout(connect_timeout)
            # SNI + certificate/hostname verification are bound to the original hostname,
            # never to the pinned IP.
            tls_sock = context.wrap_socket(raw_sock, server_hostname=request.host)
        except (socket.timeout, TimeoutError) as exc:
            raw_sock.close()
            raise FetchError("timeout", "TLS handshake timed out") from exc
        except ssl.SSLCertVerificationError as exc:
            raw_sock.close()
            raise FetchError("tls_error", "TLS certificate verification failed") from exc
        except ssl.SSLError as exc:
            raw_sock.close()
            raise FetchError("tls_error", f"TLS handshake failed ({exc.reason or type(exc).__name__})") from exc
        except OSError as exc:
            raw_sock.close()
            raise FetchError("tls_error", f"TLS handshake failed ({type(exc).__name__})") from exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            tls_sock.close()
            raise FetchError("timeout", "Fetch deadline expired during TLS handshake")
        tls_sock.settimeout(remaining)
        return tls_sock, _extract_tls_info(tls_sock)

    def request(self, request: PinnedRequest) -> RawHttpResponse:
        """Perform one HTTP GET against the pinned IP. Runs in a worker thread."""
        if request.scheme not in ("http", "https"):
            raise FetchError("scheme_not_allowed", "Only http and https are supported")
        deadline = time.monotonic() + max(0.05, float(request.read_timeout))
        sock, tls_info = self._open_socket(request)
        conn_cls = http.client.HTTPSConnection if request.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(request.host, request.port, timeout=max(0.05, float(request.connect_timeout)))
        conn.sock = sock  # pre-connected pinned socket: http.client must not resolve/connect again
        try:
            conn.request(request.method, request.target, headers=dict(request.headers))
            response = conn.getresponse()
            raw_headers = list(response.getheaders())
            header_bytes = sum(len(str(k)) + len(str(v)) + 4 for k, v in raw_headers) + 64
            if header_bytes > request.max_header_bytes:
                raise FetchError("response_headers_too_large", "Response headers exceed the configured limit")
            max_bytes = max(0, int(request.max_bytes))
            chunks: list[bytes] = []
            total = 0
            truncated = False
            while True:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    raise FetchError("timeout", "Fetch exceeded the total timeout while reading the body")
                try:
                    sock.settimeout(remaining_time)
                except OSError:
                    pass
                want = min(65536, max_bytes + 1 - total)
                if want <= 0:
                    truncated = True
                    break
                chunk = response.read(want)
                if not chunk:
                    break
                if total + len(chunk) > max_bytes:
                    chunks.append(chunk[: max_bytes - total])
                    total = max_bytes
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            body = b"".join(chunks)
            return RawHttpResponse(
                status=int(response.status),
                headers=raw_headers,
                body=body,
                truncated=truncated,
                tls=tls_info,
                ip_address=request.ip,
            )
        except FetchError:
            raise
        except (socket.timeout, TimeoutError) as exc:
            raise FetchError("timeout", "Fetch timed out while reading the response") from exc
        except ssl.SSLError as exc:
            raise FetchError("tls_error", "TLS error during HTTP exchange") from exc
        except http.client.HTTPException as exc:
            raise FetchError("protocol_error", f"Invalid HTTP response ({type(exc).__name__})") from exc
        except OSError as exc:
            raise FetchError("connection_failed", f"Connection error during HTTP exchange ({type(exc).__name__})") from exc
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
# Fetcher
# ---------------------------------------------------------------------------


class Fetcher:
    """Bounded fetch orchestrator with injectable resolver and connector."""

    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
        blocked_hostnames: Iterable[str] = (),
        blocked_suffixes: Iterable[str] = (),
        max_redirects: int = MAX_REDIRECTS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ) -> None:
        self.resolver: Resolver = resolver or default_resolver
        self.connector: Connector = connector or PinnedHttpConnector()
        self.allowed_ports = _normalize_port_list(allowed_ports)
        self.blocked_hostnames = frozenset(DEFAULT_BLOCKED_HOSTNAMES) | {h.lower() for h in blocked_hostnames}
        self.blocked_suffixes = tuple(DEFAULT_BLOCKED_SUFFIXES) + tuple(
            s.lower() if s.startswith(".") else "." + s.lower() for s in blocked_suffixes
        )
        self.max_redirects = max(0, min(MAX_REDIRECTS, int(max_redirects)))
        self.max_bytes = max(1, min(MAX_RESPONSE_BYTES, int(max_bytes)))
        self.total_timeout = max(0.1, min(MAX_TOTAL_TIMEOUT, float(total_timeout)))
        self.connect_timeout = max(0.05, min(self.total_timeout, float(connect_timeout)))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, **kwargs: Any) -> "Fetcher":
        source = os.environ if env is None else env

        def _num(name: str, default: float, lo: float, hi: float) -> float:
            try:
                value = float(str(source.get(name, default)).strip() or default)
            except (TypeError, ValueError):
                value = default
            return max(lo, min(hi, value))

        ports: tuple[int, ...] = DEFAULT_ALLOWED_PORTS
        raw_ports = str(source.get("SANDBOX_ALLOWED_PORTS", "") or "").strip()
        if raw_ports:
            try:
                ports = tuple(int(part.strip()) for part in raw_ports.split(",") if part.strip())
            except ValueError:
                ports = DEFAULT_ALLOWED_PORTS
        kwargs.setdefault("allowed_ports", ports)
        kwargs.setdefault("max_bytes", int(_num("SANDBOX_MAX_RESPONSE_BYTES", DEFAULT_MAX_BYTES, 1024, MAX_RESPONSE_BYTES)))
        kwargs.setdefault("total_timeout", _num("SANDBOX_FETCH_TIMEOUT_SECONDS", DEFAULT_TOTAL_TIMEOUT, 0.5, MAX_TOTAL_TIMEOUT))
        kwargs.setdefault("connect_timeout", _num("SANDBOX_FETCH_CONNECT_TIMEOUT_SECONDS", DEFAULT_CONNECT_TIMEOUT, 0.2, 10.0))
        return cls(**kwargs)

    # -- public API ----------------------------------------------------------
    async def fetch(
        self,
        url: str,
        *,
        max_redirects: int | None = None,
        max_bytes: int | None = None,
        total_timeout: float | None = None,
        connect_timeout: float | None = None,
    ) -> FetchResult:
        started = time.monotonic()
        requested_url = redact_url(url if isinstance(url, str) else None, MAX_URL_LENGTH)
        redirect_limit = self.max_redirects if max_redirects is None else max(0, min(MAX_REDIRECTS, int(max_redirects)))
        byte_limit = self.max_bytes if max_bytes is None else max(1, min(MAX_RESPONSE_BYTES, int(max_bytes)))
        timeout_limit = (
            self.total_timeout if total_timeout is None else max(0.1, min(MAX_TOTAL_TIMEOUT, float(total_timeout)))
        )
        connect_limit = (
            self.connect_timeout if connect_timeout is None else max(0.05, min(timeout_limit, float(connect_timeout)))
        )

        redirects: list[RedirectHop] = []
        current_url = url
        try:
            while True:
                validated = validate_url(
                    current_url,
                    allowed_ports=self.allowed_ports,
                    blocked_hostnames=self.blocked_hostnames,
                    blocked_suffixes=self.blocked_suffixes,
                )
                remaining = timeout_limit - (time.monotonic() - started)
                if remaining <= 0:
                    raise FetchError("timeout", "Fetch exceeded the total timeout")
                ips = await self._resolve(validated, min(connect_limit, remaining))
                headers = self._request_headers(validated)

                raw: RawHttpResponse | None = None
                last_error: FetchError | None = None
                for ip in ips:
                    remaining = timeout_limit - (time.monotonic() - started)
                    if remaining <= 0:
                        last_error = FetchError("timeout", "Fetch exceeded the total timeout")
                        break
                    pinned = PinnedRequest(
                        scheme=validated.scheme,
                        host=validated.host,
                        ip=ip.compressed,
                        port=validated.port,
                        method="GET",
                        target=validated.target,
                        headers=headers,
                        connect_timeout=min(connect_limit, remaining),
                        read_timeout=remaining,
                        max_bytes=byte_limit,
                        max_header_bytes=MAX_HEADER_BYTES,
                    )
                    try:
                        raw = await asyncio.wait_for(asyncio.to_thread(self.connector.request, pinned), timeout=remaining)
                        break
                    except asyncio.TimeoutError:
                        last_error = FetchError("timeout", "Fetch exceeded the total timeout")
                        break
                    except FetchError as exc:
                        last_error = exc
                        if exc.code in ("timeout", "tls_error", "protocol_error", "response_headers_too_large"):
                            break
                        continue
                    except Exception as exc:  # noqa: BLE001 - connector bugs are connection failures
                        last_error = FetchError("connection_failed", f"Connection failed ({type(exc).__name__})")
                        continue
                if raw is None:
                    raise last_error or FetchError("connection_failed", "Could not connect to the destination")

                location = _header_value(raw.headers, "location")
                if raw.status in REDIRECT_STATUSES and location is not None and location.strip():
                    if len(redirects) >= redirect_limit:
                        raise FetchError("too_many_redirects", f"Exceeded the maximum of {redirect_limit} redirect(s)")
                    next_url = urljoin(validated.url, location.strip())
                    redirects.append(
                        RedirectHop(
                            url=validated.url,
                            status_code=raw.status,
                            location=next_url[:MAX_URL_LENGTH + 64],
                            ip_address=raw.ip_address or ip.compressed,
                        )
                    )
                    current_url = next_url
                    continue

                return self._build_result(raw, validated, redirects, started, requested_url)

        except FetchError as exc:
            return FetchResult(
                success=False,
                error_code=exc.code,
                error_message=sanitize_text(exc.message, 280),
                requested_url=requested_url,
                redirects=redirects,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:  # noqa: BLE001 - never leak internals into the result
            return FetchResult(
                success=False,
                error_code="internal_error",
                error_message=f"Unexpected fetcher error ({type(exc).__name__})",
                requested_url=requested_url,
                redirects=redirects,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )

    # -- internals -----------------------------------------------------------
    async def _resolve(self, validated: ValidatedUrl, timeout: float) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        if validated.is_ip_literal:
            assert validated.ip_literal is not None
            ip = ipaddress.ip_address(validated.ip_literal)
            if not is_global_ip(ip):
                raise SsrfBlockedError("URL host is not a public internet address")
            return [ip]
        try:
            outcome = self.resolver(validated.host)
            if inspect.isawaitable(outcome):
                outcome = await asyncio.wait_for(outcome, timeout=max(0.05, timeout))
        except FetchError:
            raise
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise FetchError("timeout", "DNS resolution timed out") from exc
        except Exception as exc:  # noqa: BLE001
            raise FetchError("dns_error", f"DNS resolution failed ({type(exc).__name__})") from exc

        if outcome is None:
            answers: list[Any] = []
        elif isinstance(outcome, str):
            answers = [outcome]
        else:
            try:
                answers = list(outcome)
            except TypeError as exc:
                raise FetchError("dns_error", "DNS resolver returned an invalid answer") from exc
        if not answers:
            raise FetchError("dns_error", "DNS resolution returned no addresses")

        validated_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for answer in answers:
            text = str(answer).strip().strip("[]")
            if not text or "%" in text:
                raise FetchError("dns_error", "DNS resolver returned an invalid address")
            try:
                ip = ipaddress.ip_address(text)
            except ValueError as exc:
                raise FetchError("dns_error", "DNS resolver returned an invalid address") from exc
            if not is_global_ip(ip):
                # Any non-public answer rejects the entire hostname (no partial trust).
                raise SsrfBlockedError("Hostname resolves to a non-public internet address")
            if ip not in validated_ips:
                validated_ips.append(ip)
        return validated_ips

    def _request_headers(self, validated: ValidatedUrl) -> dict[str, str]:
        return {
            "Host": _host_header(validated.host, validated.port, validated.scheme),
            "User-Agent": USER_AGENT,
            "Accept": ACCEPT,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

    def _build_result(
        self,
        raw: RawHttpResponse,
        validated: ValidatedUrl,
        redirects: list[RedirectHop],
        started: float,
        requested_url: str | None,
    ) -> FetchResult:
        body = raw.body or b""
        safe_headers = _safe_response_headers(raw.headers)
        content_type = safe_headers.get("content-type")
        excerpt = extract_text_excerpt(body, content_type, MAX_EXCERPT_CHARS)
        return FetchResult(
            success=True,
            requested_url=requested_url,
            final_url=validated.url,
            status_code=raw.status,
            redirects=redirects,
            headers=safe_headers,
            tls=raw.tls,
            body_text_excerpt=excerpt,
            body_sha256=hashlib.sha256(body).hexdigest(),
            body_bytes=len(body),
            truncated=bool(raw.truncated),
            content_type=content_type,
            ip_address=raw.ip_address or (validated.ip_literal if validated.is_ip_literal else None),
            elapsed_ms=int((time.monotonic() - started) * 1000),
        )


async def fetch_url(url: str, **kwargs: Any) -> FetchResult:
    """One-shot convenience wrapper around :class:`Fetcher`."""
    fetcher_keys = {
        "resolver",
        "connector",
        "allowed_ports",
        "blocked_hostnames",
        "blocked_suffixes",
        "max_redirects",
        "max_bytes",
        "total_timeout",
        "connect_timeout",
    }
    fetcher_kwargs = {k: v for k, v in kwargs.items() if k in fetcher_keys}
    fetch_kwargs = {k: v for k, v in kwargs.items() if k not in fetcher_keys}
    return await Fetcher(**fetcher_kwargs).fetch(url, **fetch_kwargs)


__all__ = [
    "ACCEPT",
    "Connector",
    "DEFAULT_ALLOWED_PORTS",
    "DEFAULT_BLOCKED_HOSTNAMES",
    "DEFAULT_BLOCKED_SUFFIXES",
    "DEFAULT_MAX_BYTES",
    "FetchError",
    "FetchResult",
    "Fetcher",
    "MAX_REDIRECTS",
    "MAX_RESPONSE_BYTES",
    "PinnedHttpConnector",
    "PinnedRequest",
    "RawHttpResponse",
    "RedirectHop",
    "SAFE_RESPONSE_HEADERS",
    "SsrfBlockedError",
    "TlsInfo",
    "UrlValidationError",
    "ValidatedUrl",
    "USER_AGENT",
    "default_resolver",
    "extract_text_excerpt",
    "fetch_url",
    "is_blocked_ip",
    "is_global_ip",
    "redact_url",
    "sanitize_header_text",
    "sanitize_text",
    "validate_url",
]
