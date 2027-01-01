"""Threat-intelligence framework: registry, caching, rate limits, breakers, adapters.

Public entry points::

    from intelligence.registry import get_registry, list_providers, status, lookup

All providers are disabled by default and return ``ProviderResult(verdict=
"not_configured")`` until their env flag, credentials and license review allow use.
"""

from .registry import (
    PROVIDER_ORDER,
    ProviderRegistry,
    get_registry,
    list_providers,
    lookup,
    reset_registry,
    status,
)

__all__ = [
    "PROVIDER_ORDER",
    "ProviderRegistry",
    "get_registry",
    "list_providers",
    "lookup",
    "reset_registry",
    "status",
]
