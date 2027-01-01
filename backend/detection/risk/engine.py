"""Deterministic Risk Engine v1 (docs/02 §8).

Pure functions only: no I/O, no network, no clock-dependent scoring. The only
non-deterministic field is ``created_at`` (UTC timestamp of assessment creation).

Formula summary (weights/rules v1)
----------------------------------
* Artifact profiles: url, email, sms, qr, file. Weights per category sum to 1.0.
* Per present category ``c = max_f(severity * reliability * freshness)`` over positive
  findings; clean/negative-only categories are present with ``c = 0``; coverage gaps
  never mark a category present and their severity is ignored.
* ``score = round(100 * sum(W*c) / sum(W_present))`` (0 when nothing is present),
  then raised if a critical floor rule triggers. Floors never lower a score.
* ``coverage = sum(W_present)``.
* ``corroboration = min(1, distinct_present_sources / 3)``.
* Conflicts compare high-reliability positive findings (s>=0.7, r>=0.6) with
  high-reliability clean/negative checks (value<=0.2, r>=0.6) in the same category.
  ``k = conflicting_pairs / compared_pairs`` where compared pairs are same-category
  pairs with both reliabilities >= 0.6; ``k = 0`` when nothing was compared.
* ``ci = clamp(0.6*cov + 0.25*cor + 0.15*(1-k), 0, 1)``, ``uncertainty = 1 - ci``.
* Confidence band: high iff ci>=0.75 and cov>=0.65 and no conflicts; medium iff
  ci>=0.45 and cov>=0.35; else low.
* Level thresholds: low 0-19, guarded 20-39, suspicious 40-64, high 65-84,
  critical 85-100. Inconclusive when cov<0.30, no critical floor triggered and
  score<65. Provisional when cov<0.60 or confidence low or conflicts exist.
* ML contributes only through a usable ``source_name == "ml_classifier"`` positive
  finding. OOD/abstaining or absent ML leaves ML fields null/False and records
  ``ml_classifier`` in ``missing_evidence``.

Evidence reliability is the profile-weight-weighted mean over present categories of the
highest finding reliability in each present category (0.0 when nothing is present).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import ValidationError

from schemas.detection import Finding
from schemas.risk import (
    AppliedFloor,
    RiskAssessmentResult,
    RiskCategory,
    RiskConflict,
)

WEIGHTS_VERSION = "v1"
RULES_VERSION = "v1"

#: Default weights v1 (docs/02 §8.3). Validated to sum to 1.0 at import.
WEIGHTS_V1: dict[str, dict[str, float]] = {
    "url": {
        "threat_intel": 0.25,
        "url_structure": 0.15,
        "domain_infrastructure": 0.15,
        "redirect_behavior": 0.15,
        "brand_similarity": 0.10,
        "ml_classifier": 0.20,
    },
    "email": {
        "threat_intel": 0.20,
        "email_auth": 0.20,
        "content_social_engineering": 0.15,
        "link_analysis": 0.15,
        "brand_similarity": 0.10,
        "attachment_analysis": 0.10,
        "ml_classifier": 0.10,
    },
    "sms": {
        "threat_intel": 0.15,
        "content_social_engineering": 0.25,
        "payment_patterns": 0.20,
        "link_analysis": 0.20,
        "ml_classifier": 0.20,
    },
    "qr": {
        "threat_intel": 0.20,
        "redirect_behavior": 0.15,
        "link_analysis": 0.25,
        "brand_similarity": 0.10,
        "decoded_payload": 0.15,
        "ml_classifier": 0.15,
    },
    "file": {
        "threat_intel": 0.30,
        "file_static": 0.25,
        "sandbox_behavior": 0.20,
        "link_analysis": 0.10,
        "ml_classifier": 0.15,
    },
}

#: External artifact_type names (docs/04 uses ``message``) -> risk profile.
PROFILE_ALIASES: dict[str, str] = {
    "url": "url",
    "email": "email",
    "sms": "sms",
    "message": "sms",
    "whatsapp": "sms",
    "rcs": "sms",
    "qr": "qr",
    "file": "file",
}

#: Versioned critical floors. A floor can only raise the raw score.
FLOORS_V1: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "floors_v1.confirmed_malicious_threat_intel",
        "category": "threat_intel",
        "floor": 85,
        "min_severity": 0.9,
        "min_reliability": 0.8,
        "min_freshness": 0.5,
        "kind": "verdict",
        "description": (
            "High-reliability threat-intelligence finding reporting malicious content "
            "(s>=0.9, r>=0.8, f>=0.5) sets a minimum score of 85."
        ),
    },
    {
        "rule_id": "floors_v1.confirmed_malicious_sandbox_behavior",
        "category": "sandbox_behavior",
        "floor": 85,
        "min_severity": 0.9,
        "min_reliability": 0.8,
        "min_freshness": 0.5,
        "kind": "verdict",
        "description": (
            "High-reliability observed malicious sandbox behavior (s>=0.9, r>=0.8, "
            "f>=0.5) sets a minimum score of 85."
        ),
    },
    {
        "rule_id": "floors_v1.known_malware_signature",
        "category": "file_static",
        "floor": 85,
        "min_severity": 0.9,
        "min_reliability": 0.8,
        "min_freshness": 0.5,
        "kind": "known_malware_signature",
        "description": (
            "Static signature match for known malware test/malware content "
            "(payload.known_malware_signature=true, s>=0.9, r>=0.8, f>=0.5) sets a "
            "minimum score of 85."
        ),
    },
)

SCORE_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (85, "critical"),
    (65, "high"),
    (40, "suspicious"),
    (20, "guarded"),
    (0, "low"),
)

INCONCLUSIVE_COVERAGE_THRESHOLD = 0.30
INCONCLUSIVE_SCORE_CEILING = 65
PROVISIONAL_COVERAGE_THRESHOLD = 0.60
CONFLICT_POSITIVE_SEVERITY = 0.7
CONFLICT_CLEAN_VALUE = 0.2
CONFLICT_MIN_RELIABILITY = 0.6


def _validate_weights() -> None:
    assert set(WEIGHTS_V1) == {"url", "email", "sms", "qr", "file"}
    for profile, weights in WEIGHTS_V1.items():
        if not weights:
            raise RuntimeError(f"weights profile {profile} is empty")
        total = sum(weights.values())
        if abs(total - 1.0) > 1e-9:
            raise RuntimeError(f"weights profile {profile} sums to {total}, expected 1.0")
        for category, weight in weights.items():
            if not 0.0 <= weight <= 1.0:
                raise RuntimeError(f"weight out of range for {profile}.{category}: {weight}")


_validate_weights()


def resolve_profile(artifact_type: str) -> str:
    """Map an artifact type name to its risk profile, or raise ValueError."""
    if not isinstance(artifact_type, str):
        raise ValueError("artifact_type must be a string")
    key = artifact_type.strip().lower()
    if key not in PROFILE_ALIASES:
        raise ValueError(
            f"unsupported artifact_type {artifact_type!r}; expected one of "
            f"{sorted(PROFILE_ALIASES)}"
        )
    return PROFILE_ALIASES[key]


def risk_level_for(score: int | float) -> str:
    """Map a 0..100 score to a risk level band (without the inconclusive override)."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("score must be numeric")
    value = float(score)
    if value != value or value < 0 or value > 100:  # NaN or out of range
        raise ValueError("score must be between 0 and 100")
    for threshold, level in SCORE_THRESHOLDS:
        if value >= threshold:
            return level
    return "low"


def _clamp01(value: float) -> float:
    if value < 0.0:
        return 0.0
    if value > 1.0:
        return 1.0
    return value


def _normalize_findings(findings: Sequence[Finding | Mapping[str, Any]]) -> list[Finding]:
    normalized: list[Finding] = []
    if isinstance(findings, (str, bytes, Mapping)) or findings is None:
        raise TypeError("findings must be a sequence of Finding objects or mappings")
    for index, item in enumerate(findings):
        if isinstance(item, Finding):
            normalized.append(item)
            continue
        if isinstance(item, Mapping):
            try:
                normalized.append(Finding.model_validate(dict(item)))
            except ValidationError as exc:
                raise ValueError(f"invalid finding at index {index}: {exc}") from exc
            continue
        raise TypeError(
            f"finding at index {index} must be a Finding or mapping, got {type(item).__name__}"
        )
    return normalized


def _finding_ref(finding: Finding, index: int) -> str:
    """Stable reference for a finding: explicit id when supplied, else source#index."""
    payload = finding.payload
    for key in ("finding_id", "evidence_id"):
        candidate = payload.get(key)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()[:200]
    return f"{finding.source_name}#{index}"


def _effective_positive_value(finding: Finding) -> float:
    return _clamp01(float(finding.severity) * float(finding.reliability) * float(finding.freshness))


def _is_clean_like(finding: Finding) -> bool:
    """Clean checks and non-positive (negative) findings mark presence with value 0."""
    return finding.is_clean_check or not finding.is_positive


def _ml_usable(finding: Finding) -> bool:
    if finding.is_coverage_gap or _is_clean_like(finding):
        return False
    payload = finding.payload
    if payload.get("ood") is True or payload.get("abstained") is True:
        return False
    if str(payload.get("verdict", "")).lower() == "abstain":
        return False
    return True


def _prob_from_payload(finding: Finding) -> float:
    candidate = finding.payload.get("calibrated_probability")
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
        value = float(candidate)
        if value == value and 0.0 <= value <= 1.0:
            return value
    return _clamp01(float(finding.severity))


def _confidence_from_payload(finding: Finding) -> float:
    candidate = finding.payload.get("confidence")
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
        value = float(candidate)
        if value == value and 0.0 <= value <= 1.0:
            return value
    return _clamp01(float(finding.reliability))


def _string_or_none(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()[:128]
    return None


def _floor_triggers(
    rule: Mapping[str, Any], finding: Finding
) -> bool:
    if finding.is_coverage_gap or _is_clean_like(finding):
        return False
    if finding.category != rule["category"]:
        return False
    if float(finding.severity) < float(rule["min_severity"]):
        return False
    if float(finding.reliability) < float(rule["min_reliability"]):
        return False
    if float(finding.freshness) < float(rule["min_freshness"]):
        return False
    payload = finding.payload
    if rule["kind"] == "verdict":
        if payload.get("confirmed_malicious") is True:
            return True
        verdict = payload.get("verdict")
        if verdict is None:
            return True
        if isinstance(verdict, str) and verdict.strip().lower() == "malicious":
            return True
        return False
    if rule["kind"] == "known_malware_signature":
        return payload.get("known_malware_signature") is True
    return False


def _evaluate_floors(
    findings: list[Finding], refs: list[str]
) -> list[AppliedFloor]:
    triggered: list[AppliedFloor] = []
    for rule in FLOORS_V1:
        matched_refs = [
            refs[index]
            for index, finding in enumerate(findings)
            if _floor_triggers(rule, finding)
        ]
        if matched_refs:
            triggered.append(
                AppliedFloor(
                    rule_id=rule["rule_id"],
                    category=rule["category"],
                    floor=int(rule["floor"]),
                    finding_refs=matched_refs[:20],
                    description=rule["description"],
                )
            )
    return triggered


def _recommended_actions(
    *,
    level: str,
    artifact_type: str,
    provisional: bool,
    missing: list[str],
    has_conflicts: bool,
    ml_used: bool,
) -> list[str]:
    actions: list[str] = []
    if level in ("critical", "high"):
        actions.append(
            "Do not interact with this content: avoid clicking links, opening attachments, "
            "replying, or sending money, OTPs or credentials."
        )
        actions.append(
            "If credentials were entered, an OTP was shared, or a payment was made, contact "
            "your bank or IT security team immediately."
        )
        actions.append(
            "Report this to your security team and keep the original message or file for investigation."
        )
    elif level == "suspicious":
        actions.append(
            "Avoid clicking links, opening attachments, or sending money or credentials until "
            "the content is independently verified."
        )
        actions.append(
            "Verify the sender or request through an official channel you look up yourself "
            "(official app, website or phone number), not the contact details in this content."
        )
        actions.append("Report this to your security team so others can be warned.")
    elif level == "guarded":
        actions.append(
            "Treat this content with caution and verify the sender or destination through an "
            "official channel before acting."
        )
        actions.append(
            "Do not share OTPs, passwords, PINs or payment details in response to unexpected requests."
        )
        actions.append("Report it if it was unexpected or asks for credentials or payment.")
    elif level == "low":
        actions.append(
            "No strong risk signal was found in the checks that ran, but stay cautious with "
            "unexpected requests."
        )
        actions.append(
            "Verify the sender or destination through an official channel before sharing "
            "credentials or making a payment."
        )
    else:  # inconclusive
        actions.append(
            "Not enough checks have completed to judge this content: do not treat it as safe."
        )
        actions.append(
            "Avoid interacting with links, attachments or payment requests until additional "
            "checks complete or the sender is independently verified."
        )

    if provisional and level != "inconclusive":
        actions.append(
            "This assessment is provisional because checks are missing, confidence is low or "
            "evidence conflicts; re-run it after more checks complete."
        )
    if has_conflicts:
        actions.append(
            "Evidence conflicts: verify the conflicting findings manually before relying on this assessment."
        )
    if "threat_intel" in missing:
        actions.append(
            "Reputation lookups were not completed: missing reputation data is not evidence that "
            "the artifact is clean."
        )
    if "sandbox_behavior" in missing:
        actions.append(
            "Dynamic sandbox detonation was not run; static-only results cannot rule out what happens "
            "when the file is opened or executed."
        )
    if "email_auth" in missing:
        actions.append(
            "Email authentication (SPF/DKIM/DMARC) could not be verified; treat the sender identity as unverified."
        )
    if "ml_classifier" in missing and not ml_used:
        actions.append(
            "No usable ML classifier result contributed to this assessment; it relies on the "
            "completed rule-based and other checks only."
        )

    # Stable de-duplication preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for action in actions:
        if action not in seen:
            seen.add(action)
            unique.append(action)
    return unique


def assess(
    artifact_type: str,
    findings: Sequence[Finding | Mapping[str, Any]],
) -> RiskAssessmentResult:
    """Assess structured findings deterministically per docs/02 §8 (v1)."""
    profile = resolve_profile(artifact_type)
    weights = WEIGHTS_V1[profile]
    normalized = _normalize_findings(findings)
    refs = [_finding_ref(finding, index) for index, finding in enumerate(normalized)]

    # Coverage gaps never contribute to presence, value, conflicts or corroboration.
    applicable = [
        (index, finding)
        for index, finding in enumerate(normalized)
        if not finding.is_coverage_gap and finding.category in weights
    ]

    # --- ML gate -----------------------------------------------------------
    ml_candidates = [
        (index, finding)
        for index, finding in applicable
        if finding.source_name == "ml_classifier"
        and finding.category == "ml_classifier"
        and _ml_usable(finding)
    ]
    ml_selected: Finding | None = None
    if ml_candidates:
        # Deterministic choice: strongest effective value, then first in input order.
        ml_selected = max(
            (finding for _, finding in ml_candidates),
            key=lambda f: (_effective_positive_value(f), -normalized.index(f)),
        )

    def _excluded_from_scoring(index: int, finding: Finding) -> bool:
        # Unusable ML findings (OOD/abstain) do not mark ml_classifier present.
        return (
            finding.source_name == "ml_classifier"
            and finding.category == "ml_classifier"
            and not _ml_usable(finding)
        )

    scored = [
        (index, finding)
        for index, finding in applicable
        if not _excluded_from_scoring(index, finding)
        and not (
            finding.source_name == "ml_classifier"
            and finding.category == "ml_classifier"
            and finding is not ml_selected
        )
    ]

    # --- Categories --------------------------------------------------------
    category_models: list[RiskCategory] = []
    category_value: dict[str, float] = {}
    present_weights: dict[str, float] = {}
    present_sources: set[str] = set()
    category_reliability: dict[str, float] = {}
    category_positives: dict[str, list[tuple[int, Finding]]] = {}
    category_cleans: dict[str, list[tuple[int, Finding]]] = {}
    conflicts: list[RiskConflict] = []
    compared_pairs = 0
    conflicting_pairs = 0

    for category, weight in weights.items():
        entries = [(i, f) for i, f in scored if f.category == category]
        present = bool(entries)
        positives = [(i, f) for i, f in entries if not _is_clean_like(f)]
        cleans = [(i, f) for i, f in entries if _is_clean_like(f)]
        category_positives[category] = positives
        category_cleans[category] = cleans

        if present:
            present_weights[category] = weight
            category_reliability[category] = max(float(f.reliability) for _, f in entries)
            for _, finding in entries:
                present_sources.add(finding.source_name)

        if positives:
            value = min(1.0, max(_effective_positive_value(f) for _, f in positives))
            clean_only = False
        else:
            value = 0.0
            clean_only = present
        category_value[category] = value

        if present:
            category_models.append(
                RiskCategory(
                    category=category,
                    weight=weight,
                    value=float(value),
                    contribution=_clamp01(weight * value),
                    present=True,
                    clean=clean_only,
                    finding_refs=[refs[i] for i, _ in entries][:100],
                )
            )
        else:
            category_models.append(
                RiskCategory(
                    category=category,
                    weight=weight,
                    value=0.0,
                    contribution=0.0,
                    present=False,
                    clean=False,
                    finding_refs=[],
                )
            )

        # Conflict detection: same-category high-reliability comparisons.
        hr_positives = [
            (i, f)
            for i, f in positives
            if float(f.reliability) >= CONFLICT_MIN_RELIABILITY
        ]
        hr_cleans = [
            (i, f)
            for i, f in cleans
            if float(f.reliability) >= CONFLICT_MIN_RELIABILITY
        ]
        for p_index, p_finding in hr_positives:
            for c_index, c_finding in hr_cleans:
                compared_pairs += 1
                clean_value = 0.0  # clean/negative checks contribute 0
                if (
                    float(p_finding.severity) >= CONFLICT_POSITIVE_SEVERITY
                    and clean_value <= CONFLICT_CLEAN_VALUE
                ):
                    conflicting_pairs += 1
                    conflicts.append(
                        RiskConflict(
                            category=category,
                            description=(
                                f"High-reliability positive finding '{p_finding.title}' "
                                f"(severity {p_finding.severity:.2f}) conflicts with "
                                f"high-reliability clean check '{c_finding.title}'."
                            )[:1000],
                            positive_ref=refs[p_index],
                            clean_ref=refs[c_index],
                            positive_severity=float(p_finding.severity),
                            positive_reliability=float(p_finding.reliability),
                            clean_value=clean_value,
                            clean_reliability=float(c_finding.reliability),
                        )
                    )

    # --- Score -------------------------------------------------------------
    denom = sum(present_weights.values())
    if denom > 0:
        weighted_sum = sum(weight * category_value[category] for category, weight in present_weights.items())
        raw_score = int(round(100.0 * weighted_sum / denom))
    else:
        raw_score = 0
    raw_score = max(0, min(100, raw_score))

    triggered_floors = _evaluate_floors(normalized, refs)
    applied_floors = [floor for floor in triggered_floors if floor.floor > raw_score]
    floor_max = max((floor.floor for floor in triggered_floors), default=0)
    score = max(raw_score, floor_max, 0)
    score = min(100, score)

    # --- Coverage / corroboration / conflicts / confidence -----------------
    coverage = round(sum(present_weights.values()), 6)
    corroboration = min(1.0, len(present_sources) / 3.0)
    conflict_ratio = (conflicting_pairs / compared_pairs) if compared_pairs > 0 else 0.0
    ci = 0.6 * coverage + 0.25 * corroboration + 0.15 * (1.0 - conflict_ratio)
    ci = round(_clamp01(ci), 6)
    uncertainty = round(_clamp01(1.0 - ci), 6)

    if ci >= 0.75 and coverage >= 0.65 and len(conflicts) == 0:
        confidence_band = "high"
    elif ci >= 0.45 and coverage >= 0.35:
        confidence_band = "medium"
    else:
        confidence_band = "low"

    base_level = risk_level_for(score)
    floor_applies = bool(triggered_floors)
    if coverage < INCONCLUSIVE_COVERAGE_THRESHOLD and not floor_applies and score < INCONCLUSIVE_SCORE_CEILING:
        risk_level = "inconclusive"
    else:
        risk_level = base_level

    provisional = bool(
        coverage < PROVISIONAL_COVERAGE_THRESHOLD
        or confidence_band == "low"
        or len(conflicts) > 0
    )

    # --- Missing evidence --------------------------------------------------
    missing_evidence = [category for category in weights if category not in present_weights]
    ml_used = ml_selected is not None
    if not ml_used and "ml_classifier" not in missing_evidence:
        missing_evidence.append("ml_classifier")

    # --- Evidence reliability ---------------------------------------------
    if present_weights:
        evidence_reliability = round(
            sum(present_weights[c] * category_reliability[c] for c in present_weights) / denom, 6
        )
    else:
        evidence_reliability = 0.0
    evidence_reliability = _clamp01(evidence_reliability)

    # --- ML fields ---------------------------------------------------------
    if ml_selected is not None:
        ml_probability: float | None = _prob_from_payload(ml_selected)
        ml_model_version = _string_or_none(
            ml_selected.payload.get("model_version")
            or ml_selected.payload.get("model_key")
            or ml_selected.payload.get("version")
        )
        model_confidence: float | None = _confidence_from_payload(ml_selected)
        ml_ood = False
    else:
        ml_probability = None
        ml_model_version = None
        model_confidence = None
        ml_ood = False

    model_versions: dict[str, str] = {"rules": RULES_VERSION, "weights": WEIGHTS_VERSION}
    if ml_model_version:
        model_versions["ml_classifier"] = ml_model_version

    actions = _recommended_actions(
        level=risk_level,
        artifact_type=profile,
        provisional=provisional,
        missing=missing_evidence,
        has_conflicts=bool(conflicts),
        ml_used=ml_used,
    )

    return RiskAssessmentResult(
        artifact_type=profile,
        score=score,
        risk_level=risk_level,  # type: ignore[arg-type]
        confidence_band=confidence_band,  # type: ignore[arg-type]
        uncertainty=uncertainty,
        coverage=coverage,
        provisional=provisional,
        ml_probability=ml_probability,
        ml_model_version=ml_model_version,
        ml_ood=ml_ood,
        model_confidence=model_confidence,
        evidence_reliability=evidence_reliability,
        categories=category_models,
        conflicts=conflicts,
        missing_evidence=missing_evidence,
        applied_floors=applied_floors,
        rules_version=RULES_VERSION,
        weights_version=WEIGHTS_VERSION,
        model_versions=model_versions,
        recommended_actions=actions,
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
