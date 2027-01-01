"""Time-separated evaluation harness for PhishGuard AI ML models.

The entry point for the CLI and training pipeline is :func:`evaluate_artifact`, which
reloads a saved model artifact (verifying its checksum), reconstructs the held-out
time-separated test split recorded in metadata, scores it, and returns a
machine-readable report. :func:`evaluate_predictions` contains the pure metric logic.

Honesty rules enforced here:
* If the test split lacks enough labelled positives/negatives the report explicitly says
  ``evaluation_status: "insufficient_labels"`` and all metric values are ``null``.
* Synthetic demo results carry explicit warnings and can never satisfy promotion gates.
* OOD abstentions are reported separately; both "score every row" diagnostic metrics and
  "abstain-aware" metrics (OOD rows are not flagged as positive) are included.
"""

from __future__ import annotations

import copy
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from . import __version__ as PACKAGE_VERSION
from . import datasets, features, inference

REPORT_SCHEMA = "phishguard.ml.evaluation_report.v1"
MIN_LABELS_PER_CLASS = 5
DEFAULT_N_BOOT = 200
DEFAULT_CI_LEVEL = 0.95
DEFAULT_ECE_BINS = 10
DEFAULT_THRESHOLDS: tuple[float, ...] = tuple(round(i / 20.0, 2) for i in range(1, 20))

COUNT_KEYS = ("n", "positives", "negatives", "tp", "fp", "tn", "fn")
METRIC_KEYS = (
    "precision",
    "recall",
    "f1",
    "fpr",
    "tpr",
    "specificity",
    "fnr",
    "accuracy",
    "balanced_accuracy",
    "roc_auc",
    "pr_auc",
    "brier_score",
    "ece",
)
CI_METRICS = ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "brier_score", "ece")

SYNTHETIC_EVAL_WARNING = (
    "SYNTHETIC PIPELINE VALIDATION ONLY - these metrics were computed on generated "
    "synthetic data and say nothing about real-world phishing detection performance. "
    "Do not cite them as production metrics."
)

# Draft candidate gates from docs/07 §10 and docs/ml-models/docs/evaluation-protocol.md.
# They are starting points for review, not validated product requirements.
PROMOTION_GATES: dict[str, float | int] = {
    "min_precision": 0.90,
    "min_recall": 0.70,
    "max_fpr": 0.05,
    "max_ece": 0.10,
    "min_test_positives": 30,
    "min_test_negatives": 30,
}


# --------------------------------------------------------------------------------------
# Metric primitives
# --------------------------------------------------------------------------------------


def _finite(value: Any) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _counts(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, int]:
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _from_counts(counts: Mapping[str, int]) -> dict[str, float | None]:
    tp, fp, tn, fn = counts["tp"], counts["fp"], counts["tn"], counts["fn"]
    positives = tp + fn
    negatives = tn + fp
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / positives if positives > 0 else None
    specificity = tn / negatives if negatives > 0 else None
    fpr = fp / negatives if negatives > 0 else None
    fnr = fn / positives if positives > 0 else None
    if precision is not None and recall is not None:
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    else:
        f1 = None
    return {
        "precision": _finite(precision),
        "recall": _finite(recall),
        "f1": _finite(f1),
        "fpr": _finite(fpr),
        "tpr": _finite(recall),
        "specificity": _finite(specificity),
        "fnr": _finite(fnr),
    }


def _classification_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    counts = _counts(y_true, y_pred)
    metrics: dict[str, Any] = dict(counts)
    metrics.update(_from_counts(counts))
    metrics["accuracy"] = _finite(float(np.mean(y_true == y_pred))) if len(y_true) else None
    recall, specificity = metrics["recall"], metrics["specificity"]
    metrics["balanced_accuracy"] = (
        _finite((recall + specificity) / 2.0) if recall is not None and specificity is not None else None
    )
    metrics["predicted_positive_rate"] = _finite((counts["fp"] + counts["tp"]) / len(y_true)) if len(y_true) else None
    return metrics


def reliability_bins(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    *,
    n_bins: int = DEFAULT_ECE_BINS,
) -> list[dict[str, Any]]:
    """Equal-width confidence bins (confidence = max(p, 1-p)) used for ECE."""
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.clip(np.asarray(y_prob, dtype=float), 0.0, 1.0)
    if y_true_arr.size == 0:
        return []
    if n_bins < 1:
        raise ValueError("n_bins must be >= 1")
    predicted = (y_prob_arr >= 0.5).astype(int)
    confidence = np.maximum(y_prob_arr, 1.0 - y_prob_arr)
    correct = (predicted == y_true_arr).astype(float)
    bin_index = np.minimum((confidence * n_bins).astype(int), n_bins - 1)
    rows: list[dict[str, Any]] = []
    for index in range(n_bins):
        mask = bin_index == index
        count = int(np.sum(mask))
        if count == 0:
            continue
        rows.append({
            "bin": index,
            "lower": round(index / n_bins, 6),
            "upper": round((index + 1) / n_bins, 6),
            "count": count,
            "mean_confidence": float(np.mean(confidence[mask])),
            "accuracy": float(np.mean(correct[mask])),
            "abs_gap": float(abs(np.mean(correct[mask]) - np.mean(confidence[mask]))),
            "mean_predicted_probability": float(np.mean(y_prob_arr[mask])),
            "observed_positive_rate": float(np.mean(y_true_arr[mask])),
        })
    return rows


def expected_calibration_error(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    *,
    n_bins: int = DEFAULT_ECE_BINS,
) -> tuple[float | None, list[dict[str, Any]]]:
    """Confidence-based ECE over equal-width bins: sum_b (n_b/n) * |acc_b - conf_b|."""
    y_true_arr = np.asarray(y_true, dtype=int)
    if y_true_arr.size == 0:
        return None, []
    bins = reliability_bins(y_true_arr, y_prob, n_bins=n_bins)
    total = float(y_true_arr.size)
    ece = sum((row["count"] / total) * row["abs_gap"] for row in bins)
    return _finite(ece), bins


def _two_class(y_true: np.ndarray) -> bool:
    return bool(len(np.unique(y_true)) == 2)


def compute_metrics(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    threshold: float,
    *,
    n_bins: int = DEFAULT_ECE_BINS,
) -> dict[str, Any]:
    """Compute the full metric dictionary at a decision threshold."""
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    if y_true_arr.shape != y_prob_arr.shape:
        raise ValueError("y_true and y_prob must have the same length")
    if y_true_arr.size == 0:
        raise ValueError("cannot compute metrics on zero rows")
    if not np.all(np.isfinite(y_prob_arr)):
        raise ValueError("y_prob contains non-finite values")
    y_pred = (y_prob_arr >= threshold).astype(int)
    metrics: dict[str, Any] = _classification_metrics(y_true_arr, y_pred)
    metrics["n"] = int(y_true_arr.size)
    metrics["positives"] = int(np.sum(y_true_arr == 1))
    metrics["negatives"] = int(np.sum(y_true_arr == 0))
    metrics["threshold"] = float(threshold)
    both = _two_class(y_true_arr)
    metrics["roc_auc"] = _finite(roc_auc_score(y_true_arr, y_prob_arr)) if both else None
    metrics["pr_auc"] = _finite(average_precision_score(y_true_arr, y_prob_arr)) if both else None
    metrics["brier_score"] = _finite(float(np.mean((y_prob_arr - y_true_arr) ** 2)))
    ece, _bins = expected_calibration_error(y_true_arr, y_prob_arr, n_bins=n_bins)
    metrics["ece"] = ece
    return metrics


def _sweep_row(y_true_arr: np.ndarray, y_prob_arr: np.ndarray, threshold: float) -> dict[str, Any]:
    y_pred = (y_prob_arr >= threshold).astype(int)
    cls = _classification_metrics(y_true_arr, y_pred)
    return {
        "threshold": float(threshold),
        "tp": cls["tp"],
        "fp": cls["fp"],
        "tn": cls["tn"],
        "fn": cls["fn"],
        "precision": cls["precision"],
        "recall": cls["recall"],
        "f1": cls["f1"],
        "fpr": cls["fpr"],
        "predicted_positive_rate": cls["predicted_positive_rate"],
    }


def threshold_sweep(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    thresholds: Sequence[float] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate classification metrics at a grid of decision thresholds."""
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    grid = sorted({float(round(t, 6)) for t in (thresholds if thresholds is not None else DEFAULT_THRESHOLDS) if 0.0 < float(t) < 1.0})
    return [_sweep_row(y_true_arr, y_prob_arr, threshold) for threshold in grid]


def select_threshold(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    *,
    min_precision: float = 0.90,
    fallback: float = 0.5,
) -> dict[str, Any]:
    """Pick a decision threshold on validation data under a precision constraint.

    Candidates are the observed validation probabilities (plus the fallback). Among
    thresholds whose validation precision is >= ``min_precision`` and that predict at
    least one positive, the one with the highest recall wins (ties: higher precision,
    then higher threshold). If none qualifies, the fallback threshold is used and the
    result is explicitly marked ``constraint_met: false``.
    """
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    base: dict[str, Any] = {
        "selected_on": "validation",
        "constraint": f"precision>={float(min_precision)}",
        "min_precision": float(min_precision),
        "fallback_threshold": float(fallback),
    }
    if y_true_arr.size == 0 or not _two_class(y_true_arr):
        return {
            **base,
            "threshold": float(fallback),
            "constraint_met": False,
            "fallback_used": True,
            "candidate_count": 0,
            "reason": "validation split does not contain both classes; fallback threshold used",
            "validation_precision_at_selected": None,
            "validation_recall_at_selected": None,
        }
    candidates = sorted({float(p) for p in y_prob_arr if 0.0 <= float(p) <= 1.0} | {float(fallback)})
    best: dict[str, Any] | None = None
    for threshold in candidates:
        pred = y_prob_arr >= threshold
        tp = int(np.sum(pred & (y_true_arr == 1)))
        fp = int(np.sum(pred & (y_true_arr == 0)))
        fn = int(np.sum((~pred) & (y_true_arr == 1)))
        if tp + fp == 0:
            continue
        precision = tp / (tp + fp)
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        if precision + 1e-12 < float(min_precision):
            continue
        key = (recall, precision, threshold)
        if best is None or key > best["key"]:
            best = {
                "key": key,
                "threshold": threshold,
                "precision": precision,
                "recall": recall,
                "tp": tp,
                "fp": fp,
                "fn": fn,
            }
    if best is None:
        fallback_row = _sweep_row(y_true_arr, y_prob_arr, float(fallback))
        return {
            **base,
            "threshold": float(fallback),
            "constraint_met": False,
            "fallback_used": True,
            "candidate_count": len(candidates),
            "reason": "no candidate threshold satisfied the precision constraint on validation; fallback used",
            "validation_precision_at_selected": fallback_row["precision"],
            "validation_recall_at_selected": fallback_row["recall"],
        }
    return {
        **base,
        "threshold": float(best["threshold"]),
        "constraint_met": True,
        "fallback_used": False,
        "candidate_count": len(candidates),
        "reason": "highest validation recall among thresholds meeting the precision constraint",
        "validation_precision_at_selected": _finite(best["precision"]),
        "validation_recall_at_selected": _finite(best["recall"]),
    }


def bootstrap_confidence_intervals(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    threshold: float,
    *,
    metrics: Sequence[str] = CI_METRICS,
    n_boot: int = DEFAULT_N_BOOT,
    seed: int = 0,
    level: float = DEFAULT_CI_LEVEL,
) -> dict[str, dict[str, Any] | None]:
    """Percentile bootstrap CIs over rows (resampling rows with replacement, seeded).

    Resamples that lack a class or produce an undefined metric are skipped; ``n_valid``
    reports how many contributed. If fewer than 10 valid resamples remain, the interval
    bounds are ``None``. This is a simple row-level bootstrap and ignores grouping.
    """
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    n = int(y_true_arr.size)
    if n == 0:
        return {metric: None for metric in metrics}
    rng = np.random.default_rng(int(seed))
    samples: dict[str, list[float]] = {metric: [] for metric in metrics}
    for _ in range(int(n_boot)):
        indices = rng.integers(0, n, size=n)
        yb = y_true_arr[indices]
        pb = y_prob_arr[indices]
        both = _two_class(yb)
        if not both:
            # Precision/recall/FPR are still defined for single-class samples; AUC/PR-AUC are not.
            row = _sweep_row(yb, pb, threshold)
            values: dict[str, float | None] = {
                "precision": row["precision"],
                "recall": row["recall"],
                "f1": row["f1"],
                "fpr": row["fpr"],
                "roc_auc": None,
                "pr_auc": None,
                "brier_score": _finite(float(np.mean((pb - yb) ** 2))),
                "ece": expected_calibration_error(yb, pb)[0],
            }
        else:
            values = compute_metrics(yb, pb, threshold)
        for metric in metrics:
            value = _finite(values.get(metric))
            if value is not None:
                samples[metric].append(value)
    out: dict[str, dict[str, Any] | None] = {}
    alpha = (1.0 - float(level)) / 2.0
    for metric in metrics:
        values = samples[metric]
        entry: dict[str, Any] = {
            "lower": None,
            "upper": None,
            "level": float(level),
            "method": "bootstrap_percentile",
            "n_boot": int(n_boot),
            "n_valid": len(values),
            "seed": int(seed),
            "note": None,
        }
        if len(values) >= 10:
            entry["lower"] = _finite(float(np.quantile(values, alpha)))
            entry["upper"] = _finite(float(np.quantile(values, 1.0 - alpha)))
        else:
            entry["note"] = "fewer than 10 valid bootstrap resamples; interval not reported"
        out[metric] = entry
    return out


# --------------------------------------------------------------------------------------
# Report assembly
# --------------------------------------------------------------------------------------


def _empty_metrics(y_true: np.ndarray, threshold: float) -> dict[str, Any]:
    metrics: dict[str, Any] = {key: None for key in COUNT_KEYS + METRIC_KEYS}
    metrics["n"] = int(y_true.size)
    metrics["positives"] = int(np.sum(y_true == 1)) if y_true.size else 0
    metrics["negatives"] = int(np.sum(y_true == 0)) if y_true.size else 0
    metrics["threshold"] = float(threshold)
    return metrics


def evaluate_predictions(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray | None,
    *,
    threshold: float,
    ood_flags: Sequence[bool] | None = None,
    subgroups: Sequence[Mapping[str, str]] | None = None,
    groups: Sequence[str] | None = None,
    train_groups: Sequence[str] | set[str] | None = None,
    min_per_class: int = MIN_LABELS_PER_CLASS,
    min_slice_per_class: int = 3,
    n_boot: int = DEFAULT_N_BOOT,
    ci_seed: int = 0,
    thresholds: Sequence[float] | None = None,
    n_bins: int = DEFAULT_ECE_BINS,
) -> dict[str, Any]:
    """Evaluate labelled predictions and return the core machine-readable report.

    ``y_prob`` may be ``None`` when labels are insufficient. When sufficient it must be
    a finite probability per row. OOD rows still carry their diagnostic probability in
    ``y_prob``; ``ood_flags`` is used to derive abstention-aware metrics separately.
    """
    y_true_arr = np.asarray(y_true, dtype=int).reshape(-1)
    n = int(y_true_arr.size)
    positives = int(np.sum(y_true_arr == 1))
    negatives = int(np.sum(y_true_arr == 0))
    labels = {
        "total": n,
        "positives": positives,
        "negatives": negatives,
        "min_required_per_class": int(min_per_class),
    }
    report: dict[str, Any] = {
        "threshold": float(threshold),
        "labels": labels,
    }
    insufficient_reasons: list[str] = []
    if n == 0:
        insufficient_reasons.append("test split is empty")
    if positives < int(min_per_class):
        insufficient_reasons.append(f"only {positives} positive label(s); at least {int(min_per_class)} required")
    if negatives < int(min_per_class):
        insufficient_reasons.append(f"only {negatives} negative label(s); at least {int(min_per_class)} required")
    if y_prob is not None:
        y_prob_arr = np.asarray(y_prob, dtype=float).reshape(-1)
        if y_prob_arr.size != n:
            raise ValueError("y_prob length must match y_true length")
    else:
        y_prob_arr = np.zeros(0, dtype=float)

    if insufficient_reasons:
        report.update({
            "evaluation_status": "insufficient_labels",
            "status_reason": "insufficient labels: " + "; ".join(insufficient_reasons),
            "insufficient_reasons": insufficient_reasons,
            "scoring_policy": "not_scored_insufficient_labels",
            "metrics": _empty_metrics(y_true_arr, threshold),
            "confidence_intervals": {
                metric: {"lower": None, "upper": None, "note": "insufficient labels"}
                for metric in CI_METRICS
            },
            "threshold_sweep": [],
            "calibration": {"ece": None, "brier_score": None, "n_bins": int(n_bins), "bins": []},
            "abstention": None,
            "metrics_with_abstention": None,
            "metrics_on_non_ood": None,
            "slices": {},
            "coverage": None,
        })
        return report
    if y_prob is None:
        raise ValueError("y_prob is required when labels are sufficient")
    if not np.all(np.isfinite(y_prob_arr)):
        raise ValueError("y_prob contains non-finite values")
    if np.any((y_prob_arr < 0.0) | (y_prob_arr > 1.0)):
        raise ValueError("y_prob values must lie within [0, 1]")

    ood_arr = np.asarray([bool(x) for x in ood_flags], dtype=bool) if ood_flags is not None else np.zeros(n, dtype=bool)
    if ood_arr.size != n:
        raise ValueError("ood_flags length must match y_true length")
    if groups is not None and len(groups) != n:
        raise ValueError("groups length must match y_true length")
    if subgroups is not None and len(subgroups) != n:
        raise ValueError("subgroups length must match y_true length")

    metrics = compute_metrics(y_true_arr, y_prob_arr, threshold, n_bins=n_bins)
    ece, bins = expected_calibration_error(y_true_arr, y_prob_arr, n_bins=n_bins)
    cis = bootstrap_confidence_intervals(
        y_true_arr, y_prob_arr, threshold, n_boot=n_boot, seed=ci_seed
    )
    sweep = threshold_sweep(y_true_arr, y_prob_arr, thresholds)

    # Abstention-aware view: OOD rows produce no positive flag (the model abstains).
    flagged_aware = (y_prob_arr >= threshold) & (~ood_arr)
    aware_metrics = _classification_metrics(y_true_arr, flagged_aware.astype(int))
    aware_metrics["n"] = n
    aware_metrics["positives"] = positives
    aware_metrics["negatives"] = negatives
    aware_metrics["threshold"] = float(threshold)
    aware_metrics["abstained_rows"] = int(np.sum(ood_arr))
    aware_metrics["note"] = "OOD rows are never flagged positive; classification metrics only."

    non_ood = ~ood_arr
    non_ood_metrics: dict[str, Any] | None = None
    if int(np.sum(non_ood)) > 0:
        n_pos = int(np.sum(y_true_arr[non_ood] == 1))
        n_neg = int(np.sum(y_true_arr[non_ood] == 0))
        if n_pos >= 1 and n_neg >= 1:
            non_ood_metrics = compute_metrics(y_true_arr[non_ood], y_prob_arr[non_ood], threshold, n_bins=n_bins)
            non_ood_metrics["note"] = "Diagnostic metrics on non-OOD rows only."
        else:
            non_ood_metrics = {
                "status": "insufficient_labels",
                "n": int(np.sum(non_ood)),
                "positives": n_pos,
                "negatives": n_neg,
                "note": "non-OOD subset does not contain both classes",
            }
    abort = {
        "n_ood": int(np.sum(ood_arr)),
        "abstention_rate": _finite(float(np.mean(ood_arr))),
        "n_ood_positive": int(np.sum(ood_arr & (y_true_arr == 1))),
        "n_ood_negative": int(np.sum(ood_arr & (y_true_arr == 0))),
        "coverage": _finite(1.0 - float(np.mean(ood_arr))),
    }

    slices: dict[str, dict[str, Any]] = {}
    if subgroups is not None:
        keys = sorted({str(key) for item in subgroups for key in item.keys()})
        for key in keys:
            groups_by_value: dict[str, list[int]] = {}
            for index, item in enumerate(subgroups):
                if key in item:
                    groups_by_value.setdefault(str(item[key]), []).append(index)
            slices[key] = {}
            for value in sorted(groups_by_value):
                indices = np.asarray(groups_by_value[value], dtype=int)
                y_slice = y_true_arr[indices]
                p_slice = y_prob_arr[indices]
                pos = int(np.sum(y_slice == 1))
                neg = int(np.sum(y_slice == 0))
                entry: dict[str, Any] = {"n": int(indices.size), "positives": pos, "negatives": neg}
                if pos >= int(min_slice_per_class) and neg >= int(min_slice_per_class):
                    slice_metrics = compute_metrics(y_slice, p_slice, threshold, n_bins=n_bins)
                    entry.update({
                        "status": "ok",
                        "metrics": {
                            k: slice_metrics.get(k)
                            for k in ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "brier_score", "ece")
                        },
                    })
                else:
                    entry.update({
                        "status": "insufficient_labels",
                        "metrics": None,
                        "note": f"slice needs >= {int(min_slice_per_class)} positives and negatives; has {pos}/{neg}",
                    })
                slices[key][value] = entry

    coverage: dict[str, Any] | None = None
    if groups is not None:
        test_groups = {str(g) for g in groups}
        train_set = {str(g) for g in train_groups} if train_groups is not None else None
        coverage = {
            "test_groups": len(test_groups),
            "train_groups": len(train_set) if train_set is not None else None,
            "unseen_groups_in_test": None,
            "unseen_group_row_fraction": None,
            "group_seen_ratio": None,
            "note": None,
        }
        if train_set is not None:
            unseen = test_groups - train_set
            unseen_rows = sum(1 for g in groups if str(g) in unseen)
            coverage["unseen_groups_in_test"] = len(unseen)
            coverage["unseen_group_row_fraction"] = _finite(unseen_rows / n) if n else None
            coverage["group_seen_ratio"] = _finite(len(test_groups & train_set) / len(test_groups)) if test_groups else None
            coverage["unseen_group_rows"] = int(unseen_rows)
    else:
        coverage = {
            "test_groups": None,
            "train_groups": None,
            "unseen_groups_in_test": None,
            "unseen_group_row_fraction": None,
            "group_seen_ratio": None,
            "note": "group coverage requires groups (and optionally train_groups)",
        }

    report.update({
        "evaluation_status": "ok",
        "status_reason": None,
        "insufficient_reasons": [],
        "scoring_policy": "all_rows_probability",
        "metrics": metrics,
        "confidence_intervals": cis,
        "threshold_sweep": sweep,
        "calibration": {
            "ece": ece,
            "ece_definition": "confidence-based expected calibration error, equal-width bins on max(p, 1-p)",
            "brier_score": metrics["brier_score"],
            "n_bins": int(n_bins),
            "bins": bins,
        },
        "abstention": abort,
        "metrics_with_abstention": aware_metrics,
        "metrics_on_non_ood": non_ood_metrics,
        "slices": slices,
        "coverage": coverage,
    })
    return report


def assess_promotion_gates(
    report: Mapping[str, Any],
    *,
    dataset_eligibility_reasons: Sequence[str],
    gates: Mapping[str, float | int] = PROMOTION_GATES,
) -> dict[str, Any]:
    """Compare an evaluation report with the draft candidate promotion gates."""
    status = report.get("evaluation_status")
    metrics = report.get("metrics") or {}
    labels = report.get("labels") or {}
    ok = status == "ok"
    checks: list[dict[str, Any]] = []

    def _gate(name: str, passed: bool, value: Any, threshold: Any, note: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "value": value, "threshold": threshold, "note": note})

    _gate("evaluation_labels_sufficient", ok, status, "ok", "test labels must be sufficient for every metric")
    precision = metrics.get("precision") if ok else None
    _gate("min_precision", precision is not None and precision >= gates["min_precision"], precision, gates["min_precision"])
    recall = metrics.get("recall") if ok else None
    _gate("min_recall", recall is not None and recall >= gates["min_recall"], recall, gates["min_recall"])
    fpr = metrics.get("fpr") if ok else None
    _gate("max_fpr", fpr is not None and fpr <= gates["max_fpr"], fpr, gates["max_fpr"])
    ece = metrics.get("ece") if ok else None
    _gate("max_ece", ece is not None and ece <= gates["max_ece"], ece, gates["max_ece"])
    test_pos = labels.get("positives", 0) or 0
    test_neg = labels.get("negatives", 0) or 0
    _gate("min_test_positives", test_pos >= gates["min_test_positives"], test_pos, gates["min_test_positives"])
    _gate("min_test_negatives", test_neg >= gates["min_test_negatives"], test_neg, gates["min_test_negatives"])
    reasons = list(dataset_eligibility_reasons)
    _gate(
        "dataset_license_provenance_approved",
        not reasons,
        "eligible" if not reasons else "ineligible",
        "licensed + approved provenance + not synthetic",
        "; ".join(reasons),
    )
    all_passed = all(check["passed"] for check in checks)
    return {
        "gates": checks,
        "all_gates_passed": bool(all_passed),
        "production_eligible": bool(all_passed and not reasons),
        "dataset_eligibility_reasons": reasons,
        "gates_are_draft_candidates": True,
        "note": (
            "Passing these draft gates is necessary but NOT sufficient for production. Activation "
            "requires human approval and a registry update; this harness never activates models."
        ),
    }


# --------------------------------------------------------------------------------------
# Artifact-level evaluation
# --------------------------------------------------------------------------------------


def _reconstruct_test_split(
    metadata: Mapping[str, Any],
    loaded: inference.LoadedModel,
    *,
    registry_path: str | Path | None = None,
    registry: Mapping[str, Any] | None = None,
    base_dir: str | Path | None = None,
) -> tuple[list[dict[str, Any]], datasets.TemporalSplit, dict[str, Any]]:
    """Rebuild the exact dataset and temporal split recorded in model metadata."""
    ds_meta = metadata.get("dataset") or {}
    artifact_type = features.normalize_artifact_type(metadata["artifact_type"])
    dataset_id = ds_meta.get("id")
    if ds_meta.get("is_synthetic"):
        synth = ds_meta.get("synthetic_parameters") or {}
        raw_records = datasets.generate_synthetic_records(
            artifact_type,
            rows=int(synth.get("rows", datasets.DEFAULT_SYNTHETIC_ROWS)),
            seed=int(synth.get("seed", datasets.DEFAULT_SYNTHETIC_SEED)),
            start_date=str(synth.get("start_date", datasets.DEFAULT_SYNTHETIC_START)),
            span_days=int(synth.get("span_days", datasets.DEFAULT_SYNTHETIC_SPAN_DAYS)),
        )
        records = datasets.parse_records(raw_records, artifact_type=artifact_type, context="synthetic records")
        dataset_meta = {
            "id": dataset_id,
            "name": ds_meta.get("name"),
            "kind": ds_meta.get("kind", "synthetic_demo"),
            "is_synthetic": True,
            "license": copy.deepcopy(ds_meta.get("license")),
            "provenance": copy.deepcopy(ds_meta.get("provenance")),
            "label_source": copy.deepcopy(ds_meta.get("label_source")),
            "production_eligibility_reasons": list(ds_meta.get("production_eligibility_reasons") or []),
            "source": "regenerated from recorded generator parameters",
        }
    else:
        if registry is None:
            if registry_path is None:
                raise datasets.DatasetError(
                    "evaluation of a real-dataset model requires --registry (datasets/registry.json)"
                )
            registry = datasets.load_registry(registry_path)
        entry = datasets.get_dataset_entry(registry, str(dataset_id))
        reg_base = Path(base_dir) if base_dir is not None else (
            Path(registry_path).parent if registry_path is not None else Path(".")
        )
        records = datasets.load_real_dataset_records(entry, artifact_type=artifact_type, base_dir=reg_base)
        dataset_meta = {
            "id": entry.get("id"),
            "name": entry.get("name"),
            "kind": entry.get("kind"),
            "is_synthetic": bool(entry.get("is_synthetic")),
            "status": entry.get("status"),
            "license": copy.deepcopy(entry.get("license")),
            "provenance": copy.deepcopy(entry.get("provenance")),
            "label_source": copy.deepcopy(entry.get("label_source")),
            "production_eligibility_reasons": datasets.production_eligibility_reasons(entry),
            "source": "loaded from registry-registered files",
        }

    split_meta = ds_meta.get("split") or {}
    split = datasets.split_time_separated(
        records,
        artifact_type=artifact_type,
        train_end=split_meta.get("train_end"),
        validation_end=split_meta.get("validation_end"),
        isolate_groups=bool(split_meta.get("isolate_groups", True)),
        deduplicate=bool(split_meta.get("deduplicate", True)),
    )
    recorded_digest = split_meta.get("test_set_sha256")
    actual_digest = split.summary.get("test_set_sha256")
    split_info = {
        "strategy": "time_separated",
        "train_end": split.train_end,
        "validation_end": split.validation_end,
        "isolate_groups": bool(split_meta.get("isolate_groups", True)),
        "deduplicate": bool(split_meta.get("deduplicate", True)),
        "counts": copy.deepcopy(split.summary.get("splits")),
        "duplicates_removed": split.summary.get("duplicates_removed"),
        "group_leakage_removed": copy.deepcopy(split.summary.get("group_leakage_removed")),
        "recorded_test_set_sha256": recorded_digest,
        "reconstructed_test_set_sha256": actual_digest,
        "test_set_verified": bool(recorded_digest is not None and actual_digest is not None and recorded_digest == actual_digest),
    }
    return split.test, split, {"dataset": dataset_meta, "split": split_info, "train_groups": sorted({str(r["group"]) for r in split.train})}


def evaluate_artifact(
    artifact_dir: str | Path,
    *,
    registry_path: str | Path | None = None,
    registry: Mapping[str, Any] | None = None,
    base_dir: str | Path | None = None,
    n_boot: int = DEFAULT_N_BOOT,
    ci_seed: int = 0,
    thresholds: Sequence[float] | None = None,
    min_per_class: int = MIN_LABELS_PER_CLASS,
    verify_checksum: bool = True,
) -> dict[str, Any]:
    """Evaluate a saved artifact on its recorded held-out time-separated test split."""
    loaded = inference.load_model_bundle(artifact_dir, verify_checksum=verify_checksum)
    metadata = loaded.metadata
    if metadata.get("feature_schema_version") != features.FEATURE_SCHEMA_VERSION:
        raise inference.ModelLoadError(
            f"artifact feature schema {metadata.get('feature_schema_version')!r} is incompatible with "
            f"{features.FEATURE_SCHEMA_VERSION!r}"
        )
    artifact_type = features.normalize_artifact_type(metadata["artifact_type"])
    test_records, split, context = _reconstruct_test_split(
        metadata, loaded, registry_path=registry_path, registry=registry, base_dir=base_dir
    )
    threshold = float(metadata["decision_threshold"])

    y_true: list[int] = []
    y_prob: list[float] = []
    ood_flags: list[bool] = []
    subgroups: list[Mapping[str, str]] = []
    for record in test_records:
        scored = inference.score_for_evaluation(loaded, record["artifact"], artifact_type=artifact_type)
        y_true.append(int(record["label"]))
        y_prob.append(float(scored["probability"]))
        ood_flags.append(bool(scored["ood"]))
        raw_subgroups = record.get("subgroups") or {}
        subgroups.append({str(k): str(v) for k, v in raw_subgroups.items()})

    min_required = int(max(min_per_class, 1))
    y_true_arr = np.asarray(y_true, dtype=int)
    positives = int(np.sum(y_true_arr == 1))
    negatives = int(np.sum(y_true_arr == 0))
    sufficient = len(test_records) > 0 and positives >= min_required and negatives >= min_required

    core = evaluate_predictions(
        y_true_arr,
        np.asarray(y_prob, dtype=float) if sufficient else None,
        threshold=threshold,
        ood_flags=ood_flags if sufficient else None,
        subgroups=subgroups if sufficient else None,
        groups=[str(r["group"]) for r in test_records],
        train_groups=context["train_groups"],
        min_per_class=min_per_class,
        n_boot=n_boot,
        ci_seed=ci_seed,
        thresholds=thresholds,
    )

    dataset_meta = context["dataset"]
    is_synthetic = bool(dataset_meta.get("is_synthetic"))
    eligibility_reasons = list(dataset_meta.get("production_eligibility_reasons") or [])
    if is_synthetic and not eligibility_reasons:
        # Defensive: synthetic data is never production-eligible even if metadata was edited.
        eligibility_reasons.append("dataset is synthetic demo data (pipeline tests only)")

    gates = assess_promotion_gates(core, dataset_eligibility_reasons=eligibility_reasons)
    # A mismatch between the recorded test split and the reconstructed split invalidates gates.
    split_verified = bool(context["split"]["test_set_verified"])
    if not split_verified:
        for check in gates["gates"]:
            if check["name"] == "test_set_verified":
                check["passed"] = False
        gates["gates"].append({
            "name": "test_set_verified",
            "passed": False,
            "value": context["split"]["reconstructed_test_set_sha256"],
            "threshold": context["split"]["recorded_test_set_sha256"],
            "note": "reconstructed test split digest does not match the digest recorded during training",
        })
        gates["all_gates_passed"] = False
        gates["production_eligible"] = False
    else:
        gates["gates"].append({
            "name": "test_set_verified",
            "passed": True,
            "value": split_verified,
            "threshold": True,
            "note": "reconstructed test split matches the digest recorded during training",
        })

    warnings: list[str] = []
    if is_synthetic:
        warnings.append(SYNTHETIC_EVAL_WARNING)
    if not split_verified:
        warnings.append("Reconstructed test split digest did not match the digest recorded during training; treat results as unverified.")
    if not dataset_meta.get("provenance", {}).get("approved_for_training", False) and not is_synthetic:
        warnings.append("Dataset provenance is not approved for training; this evaluation cannot support production use.")

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "package_version": PACKAGE_VERSION,
        "model": {
            "model_key": metadata.get("model_key"),
            "model_version": metadata.get("model_version"),
            "artifact_sha256": metadata.get("artifact_sha256"),
            "framework": metadata.get("framework"),
            "feature_schema_version": metadata.get("feature_schema_version"),
            "artifact_type": artifact_type,
            "decision_threshold": threshold,
            "calibration_method": metadata.get("calibration_method"),
            "deployment_status": metadata.get("deployment_status"),
            "registry": copy.deepcopy(metadata.get("registry")),
        },
        "dataset": dataset_meta,
        "split": context["split"],
        "synthetic": is_synthetic,
        "synthetic_warning": SYNTHETIC_EVAL_WARNING if is_synthetic else None,
        "evaluation_status": core["evaluation_status"],
        "status_reason": core["status_reason"],
        "insufficient_reasons": core["insufficient_reasons"],
        "scoring_policy": core["scoring_policy"],
        "threshold": threshold,
        "labels": core["labels"],
        "metrics": core["metrics"],
        "confidence_intervals": core["confidence_intervals"],
        "threshold_sweep": core["threshold_sweep"],
        "calibration": core["calibration"],
        "abstention": core["abstention"],
        "metrics_with_abstention": core["metrics_with_abstention"],
        "metrics_on_non_ood": core["metrics_on_non_ood"],
        "slices": core["slices"],
        "coverage": core["coverage"],
        "promotion_gates": gates,
        "warnings": warnings,
        "limitations": [
            "Metrics are valid only for the recorded time-separated test split and dataset version.",
            "Bootstrap confidence intervals resample rows and ignore group/campaign correlation.",
            "Draft promotion gates are unvalidated starting points; human review is required.",
            "This harness never activates or deploys models; deployment_status is recorded in metadata.",
        ],
    }
    return report


def write_report(report: Mapping[str, Any], path: str | Path) -> Path:
    """Write a machine-readable evaluation report as pretty JSON."""
    import json

    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


__all__ = [
    "CI_METRICS",
    "COUNT_KEYS",
    "DEFAULT_ECE_BINS",
    "DEFAULT_N_BOOT",
    "DEFAULT_THRESHOLDS",
    "METRIC_KEYS",
    "MIN_LABELS_PER_CLASS",
    "PROMOTION_GATES",
    "REPORT_SCHEMA",
    "SYNTHETIC_EVAL_WARNING",
    "assess_promotion_gates",
    "bootstrap_confidence_intervals",
    "compute_metrics",
    "evaluate_artifact",
    "evaluate_predictions",
    "expected_calibration_error",
    "reliability_bins",
    "select_threshold",
    "threshold_sweep",
    "write_report",
]
