"""Environment-driven configuration for the threat-intelligence framework.

Reads the same variable names as ``.env.example``. Nothing here has a live default:
every provider flag defaults to ``false`` and every credential defaults to blank, so a
fresh checkout reports ``not_configured`` for all external providers.

Global kill switch: ``TI_ENABLED``. When explicitly set to ``false`` every provider is
treated as disabled. When unset it defaults to ``true`` so per-provider flags
(``VIRUSTOTAL_ENABLED`` etc.) control each adapter independently.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

_TRUTHY = {"1", "true", "yes", "on", "y", "t"}
_FALSY = {"0", "false", "no", "off", "n", "f", ""}


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    value = str(raw).strip().lower()
    if value in _TRUTHY:
        return True
    if value in _FALSY:
        return False
    return default


def _read_dotenv(path: Path) -> dict[str, str]:
    """Minimal ``.env`` reader (KEY=VALUE, ``export`` prefix, ``#`` comments, quotes)."""
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        else:
            val = val.split(" #", 1)[0].strip()
        if key:
            values[key] = val
    return values


def _load_env_files() -> dict[str, str]:
    """Repo-root and backend ``.env`` files; real process env always wins."""
    here = Path(__file__).resolve()
    candidates = [here.parents[2] / ".env", here.parents[1] / ".env"]
    merged: dict[str, str] = {}
    for path in reversed(candidates):  # root first, backend overrides root
        merged.update(_read_dotenv(path))
    for key, value in os.environ.items():
        merged[key] = value
    return merged


# Provider rate limit defaults: (requests per minute, burst capacity).
DEFAULT_RATE_LIMITS: dict[str, tuple[int, int]] = {
    "virustotal": (4, 4),
    "urlhaus": (30, 10),
    "phishtank": (10, 5),
    "google_web_risk": (60, 20),
    "abuseipdb": (30, 10),
    "openphish": (10, 10),
    "rdap": (20, 8),
    "dns": (120, 30),
}

DEFAULT_CACHE_TTL_SECONDS: dict[str, int] = {
    "malicious": 86_400,
    "suspicious": 21_600,
    "clean": 3_600,
    "unknown": 900,
}


@dataclass(frozen=True)
class Settings:
    """Immutable configuration snapshot for one registry refresh."""

    values: Mapping[str, str]
    source: str = "environment"
    ti_enabled: bool = True
    timeout_seconds: float = 8.0
    max_retries: int = 2
    retry_backoff_base: float = 0.2
    retry_backoff_max: float = 2.0
    failure_threshold: int = 5
    cooldown_seconds: float = 60.0
    cache_enabled: bool = True
    redis_url: str | None = None
    cache_ttl: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_CACHE_TTL_SECONDS))
    rate_limits: dict[str, tuple[int, int]] = field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))

    # -- primitive accessors -------------------------------------------------
    def get(self, name: str, default: str = "") -> str:
        value = self.values.get(name)
        if value is None:
            return default
        return str(value).strip()

    def flag(self, name: str, default: bool = False) -> bool:
        if name not in self.values:
            return default
        return _parse_bool(self.values.get(name), default=default)

    def number(self, name: str, default: float, *, minimum: float | None = None, maximum: float | None = None) -> float:
        try:
            parsed = float(self.get(name, str(default)))
        except (TypeError, ValueError):
            parsed = default
        if minimum is not None:
            parsed = max(minimum, parsed)
        if maximum is not None:
            parsed = min(maximum, parsed)
        return parsed

    def integer(self, name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
        try:
            parsed = int(float(self.get(name, str(default))))
        except (TypeError, ValueError):
            parsed = default
        if minimum is not None:
            parsed = max(minimum, parsed)
        if maximum is not None:
            parsed = min(maximum, parsed)
        return parsed


def load_settings(values: Mapping[str, str] | None = None) -> Settings:
    """Build a :class:`Settings` snapshot.

    ``values`` may be passed explicitly (tests / dependency injection). Otherwise the
    process environment merged over optional ``.env`` files is used.
    """
    if values is None:
        raw: Mapping[str, str] = _load_env_files()
        source = "environment+.env"
    else:
        raw = dict(values)
        source = "explicit"

    ti_enabled = _parse_bool(raw.get("TI_ENABLED"), default=True)

    redis_url = str(raw.get("REDIS_URL") or "").strip() or None
    if not _parse_bool(raw.get("TI_REDIS_ENABLED"), default=True):
        redis_url = None

    cache_ttl = dict(DEFAULT_CACHE_TTL_SECONDS)
    cache_env = {
        "malicious": "TI_CACHE_MALICIOUS_TTL_SECONDS",
        "suspicious": "TI_CACHE_SUSPICIOUS_TTL_SECONDS",
        "clean": "TI_CACHE_CLEAN_TTL_SECONDS",
        "unknown": "TI_CACHE_UNKNOWN_TTL_SECONDS",
    }
    rate_limits = dict(DEFAULT_RATE_LIMITS)

    def _num(name: str, default: float, lo: float, hi: float) -> float:
        try:
            parsed = float(str(raw.get(name, default)).strip() or default)
        except (TypeError, ValueError):
            parsed = default
        return max(lo, min(hi, parsed))

    def _int(name: str, default: int, lo: int, hi: int) -> int:
        return int(_num(name, float(default), float(lo), float(hi)))

    for verdict, env_name in cache_env.items():
        cache_ttl[verdict] = _int(env_name, cache_ttl[verdict], 0, 86_400)

    for key, (rpm_default, burst_default) in DEFAULT_RATE_LIMITS.items():
        prefix = f"TI_{key.upper()}_RPM"
        burst_prefix = f"TI_{key.upper()}_BURST"
        rpm = _int(prefix, rpm_default, 1, 100_000)
        burst = _int(burst_prefix, min(burst_default, max(1, burst_default)), 1, 100_000)
        rate_limits[key] = (rpm, burst)

    return Settings(
        values=raw,
        source=source,
        ti_enabled=ti_enabled,
        timeout_seconds=_num("TI_TIMEOUT_SECONDS", 8.0, 0.5, 30.0),
        max_retries=_int("TI_MAX_RETRIES", 2, 0, 5),
        retry_backoff_base=_num("TI_RETRY_BACKOFF_BASE_SECONDS", 0.2, 0.0, 5.0),
        retry_backoff_max=_num("TI_RETRY_BACKOFF_MAX_SECONDS", 2.0, 0.0, 10.0),
        failure_threshold=_int("TI_CIRCUIT_FAILURE_THRESHOLD", 5, 1, 100),
        cooldown_seconds=_num("TI_CIRCUIT_COOLDOWN_SECONDS", 60.0, 0.1, 3600.0),
        cache_enabled=_parse_bool(raw.get("TI_CACHE_ENABLED"), default=True),
        redis_url=redis_url,
        cache_ttl=cache_ttl,
        rate_limits=rate_limits,
    )


__all__ = [
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_RATE_LIMITS",
    "Settings",
    "load_settings",
]
