"""Deterministic risk scoring package (docs/02 §8)."""

from detection.risk.engine import (
    FLOORS_V1,
    PROFILE_ALIASES,
    RULES_VERSION,
    WEIGHTS_V1,
    WEIGHTS_VERSION,
    assess,
    resolve_profile,
    risk_level_for,
)

__all__ = [
    "FLOORS_V1",
    "PROFILE_ALIASES",
    "RULES_VERSION",
    "WEIGHTS_V1",
    "WEIGHTS_VERSION",
    "assess",
    "resolve_profile",
    "risk_level_for",
]
