"""Out-of-distribution (OOD) detection shared by training and inference.

Two complementary checks are fitted **only** on the training split:

1. **Feature-range envelope** – every numeric feature must lie inside
   ``[train_min - tol, train_max + tol]`` where ``tol = ratio * (train_max - train_min)``.
   A feature that was constant in training therefore flags any unseen value. This catches
   schema/range violations and inputs unlike anything seen during training.
2. **Isolation Forest** – an ``IsolationForest`` on standardised training features; rows
   whose anomaly score falls below the training low-quantile minus a margin are flagged.
3. **Language scope** (message models only, handled by the caller/inference layer) – the
   heuristic language hint must be one of ``en|hi|mr|mixed``; ``other``/``unknown``
   triggers OOD so the model abstains instead of guessing.

When OOD is triggered, inference returns ``abstain`` with ``probability=None`` so no
low-risk ML signal can be produced from an input the model does not understand.
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .features import allowed_language_hints

OOD_METHOD = "feature_range+isolation_forest"
DEFAULT_RANGE_TOLERANCE_RATIO = 0.05
DEFAULT_IFOREST_QUANTILE = 0.01
DEFAULT_IFOREST_MARGIN = 0.05
DEFAULT_IFOREST_ESTIMATORS = 100

_FEATURE_EPSILON = 1e-9


def fit_ood_detector(
    X: np.ndarray,
    feature_names: Sequence[str],
    *,
    seed: int = 0,
    range_tolerance_ratio: float = DEFAULT_RANGE_TOLERANCE_RATIO,
    iforest_quantile: float = DEFAULT_IFOREST_QUANTILE,
    iforest_margin: float = DEFAULT_IFOREST_MARGIN,
    n_estimators: int = DEFAULT_IFOREST_ESTIMATORS,
    enable_isolation_forest: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fit OOD state on the training matrix.

    Returns ``(state, models)``: ``state`` is JSON-serialisable metadata; ``models`` holds
    fitted objects (``iforest_pipeline``) that must be stored inside the model artifact.
    """
    X = np.asarray(X, dtype=float)
    if X.ndim != 2 or X.shape[0] == 0:
        raise ValueError("OOD fitting requires a non-empty 2-D feature matrix")
    if X.shape[1] != len(feature_names):
        raise ValueError("feature_names length does not match X columns")
    if not 0.0 <= range_tolerance_ratio <= 1.0:
        raise ValueError("range_tolerance_ratio must be within [0, 1]")

    observed_min = np.min(X, axis=0)
    observed_max = np.max(X, axis=0)
    spans = observed_max - observed_min
    tolerance = range_tolerance_ratio * spans
    lower = observed_min - tolerance
    upper = observed_max + tolerance
    medians = np.median(X, axis=0)

    pipeline: Pipeline | None = None
    threshold: float | None = None
    if enable_isolation_forest and X.shape[0] >= 8:
        pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(
                n_estimators=int(n_estimators),
                contamination="auto",
                max_samples=min(256, X.shape[0]),
                random_state=int(seed),
                n_jobs=1,
            )),
        ])
        pipeline.fit(X)
        scores = pipeline.decision_function(X)
        threshold = float(np.percentile(scores, iforest_quantile * 100.0) - iforest_margin)
    else:
        pipeline = None

    state: dict[str, Any] = {
        "method": OOD_METHOD,
        "feature_names": list(feature_names),
        "observed_min": [float(v) for v in observed_min],
        "observed_max": [float(v) for v in observed_max],
        "lower": [float(v) for v in lower],
        "upper": [float(v) for v in upper],
        "range_tolerance_ratio": float(range_tolerance_ratio),
        "feature_medians": [float(v) for v in medians],
        "isolation_forest": {
            "enabled": pipeline is not None,
            "score_threshold": threshold,
            "train_quantile": float(iforest_quantile),
            "margin": float(iforest_margin),
            "n_estimators": int(n_estimators),
            "seed": int(seed),
        },
        "language_scope": {
            "applies_to": "message",
            "allowed_hints": sorted(allowed_language_hints()),
            "outside_scope_hints": ["other", "unknown"],
        },
    }
    models: dict[str, Any] = {"iforest_pipeline": pipeline}
    return state, models


def check_ood(
    state: dict[str, Any],
    models: dict[str, Any],
    feature_vector: Sequence[float],
    *,
    artifact_type: str,
    language_hint: str | None = None,
) -> dict[str, Any]:
    """Evaluate OOD checks for one artifact; returns a details dict with ``ood`` flag."""
    vector = np.asarray(feature_vector, dtype=float)
    names = state["feature_names"]
    lower = np.asarray(state["lower"], dtype=float)
    upper = np.asarray(state["upper"], dtype=float)

    reasons: list[str] = []
    range_violations: list[dict[str, Any]] = []
    if vector.shape[0] != len(names):
        reasons.append(f"feature_schema_mismatch:expected_{len(names)}_got_{vector.shape[0]}")
    else:
        if not bool(np.all(np.isfinite(vector))):
            reasons.append("non_finite_feature_value")
        for index, name in enumerate(names):
            value = float(vector[index])
            if value < float(lower[index]) - _FEATURE_EPSILON or value > float(upper[index]) + _FEATURE_EPSILON:
                range_violations.append({
                    "feature": name,
                    "value": value,
                    "lower_bound": float(lower[index]),
                    "upper_bound": float(upper[index]),
                    "observed_train_min": float(state["observed_min"][index]),
                    "observed_train_max": float(state["observed_max"][index]),
                })
        if range_violations:
            for violation in range_violations[:10]:
                reasons.append(f"feature_out_of_range:{violation['feature']}")

    if artifact_type == "message":
        hint = language_hint if language_hint is not None else "unknown"
        if hint not in allowed_language_hints():
            reasons.append(f"unknown_language:{hint}")

    iforest_info = state.get("isolation_forest", {})
    iforest_score: float | None = None
    iforest_threshold = iforest_info.get("score_threshold")
    pipeline = models.get("iforest_pipeline") if isinstance(models, dict) else None
    if iforest_info.get("enabled") and pipeline is not None and iforest_threshold is not None and vector.shape[0] == len(names):
        iforest_score = float(pipeline.decision_function(vector.reshape(1, -1))[0])
        if iforest_score < float(iforest_threshold):
            reasons.append("isolation_forest_anomaly")

    return {
        "ood": bool(reasons),
        "ood_reasons": reasons,
        "ood_details": {
            "method": state.get("method", OOD_METHOD),
            "range_violations": range_violations[:10],
            "isolation_forest_score": iforest_score,
            "isolation_forest_threshold": float(iforest_threshold) if iforest_threshold is not None else None,
            "language_hint": language_hint,
        },
    }


__all__ = [
    "DEFAULT_IFOREST_ESTIMATORS",
    "DEFAULT_IFOREST_MARGIN",
    "DEFAULT_IFOREST_QUANTILE",
    "DEFAULT_RANGE_TOLERANCE_RATIO",
    "OOD_METHOD",
    "check_ood",
    "fit_ood_detector",
]
