"""Offline training pipeline: features -> base model -> calibration -> threshold -> OOD.

The pipeline is deliberately conservative about deployment:

* ``deployment_status`` is **always** ``"not_deployed"``; ``is_active`` and ``approved``
  in registry metadata are always ``False``. Training never activates or deploys a model.
* Production eligibility is assessed and recorded (dataset license/provenance, non-synthetic
  data, draft evaluation gates) with explicit reasons. Synthetic demo datasets can never
  be production-eligible.
* Calibration uses ``CalibratedClassifierCV`` on a *frozen* base estimator fitted on the
  training period, calibrated on the later time-ordered validation period (no random
  cross-validation leakage). Threshold selection and OOD fitting use only train/validation.
* The held-out latest test period is scored by :mod:`phishguard_ml.evaluate` and reported
  separately; validation diagnostics are labelled optimistic.
"""

from __future__ import annotations

import copy
import json
import platform
import sys
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import sklearn
import yaml
from scipy import sparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from . import __version__ as PACKAGE_VERSION
from . import datasets, evaluate, features, inference, ood

METADATA_SCHEMA = inference.METADATA_SCHEMA
METRICS_SCHEMA = "phishguard.ml.metrics.v1"
MODEL_CARD_SCHEMA = "phishguard.ml.model_card.v1"
TRAIN_REPORT_SCHEMA = "phishguard.ml.training_report.v1"

DEFAULT_MODEL_KEYS = {
    "url": "url_phishing",
    "email": "email_phishing",
    "message": "message_scam",
}
MODEL_FAMILIES = ("logistic_regression", "hist_gradient_boosting", "xgboost")
CALIBRATION_METHODS = ("sigmoid", "isotonic")
TEXT_ARTIFACT_TYPES = ("email", "message")
SYNTHETIC_VERSION_SUFFIX = "-synthetic"


class TrainingError(Exception):
    """Raised when training cannot proceed honestly (bad config, data gates, etc.)."""


# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------


def default_config(artifact_type: str = "url") -> dict[str, Any]:
    """Return a fresh default configuration (local synthetic pipeline only)."""
    art_type = features.normalize_artifact_type(artifact_type)
    return {
        "run_name": f"{art_type}-baseline-synthetic",
        "dataset_id": datasets.SYNTHETIC_DATASET_ID,
        "artifact_type": art_type,
        "model_key": None,
        "model_version": "0.1.0",
        "seed": 20261226,
        "registry_path": "datasets/registry.json",
        "output_dir": f"artifacts/demo-synthetic/{art_type}-baseline",
        "dataset": {
            "synthetic": {
                "rows": datasets.DEFAULT_SYNTHETIC_ROWS,
                "seed": 20261226,
                "start_date": datasets.DEFAULT_SYNTHETIC_START,
                "span_days": datasets.DEFAULT_SYNTHETIC_SPAN_DAYS,
            },
            "train_end": None,
            "validation_end": None,
            "train_fraction": 2.0 / 3.0,
            "validation_fraction": 1.0 / 6.0,
            "isolate_groups": True,
            "deduplicate": True,
        },
        "model": {
            "family": "logistic_regression",
            "calibration": {"method": "sigmoid", "cv_folds": 2},
            "tfidf": {
                "enabled": True,
                "max_features": 4000,
                "ngram_range": [1, 2],
                "min_df": 1,
                "sublinear_tf": True,
            },
            "logistic_regression": {
                "C": 1.0,
                "max_iter": 2000,
                "class_weight": "balanced",
            },
            "hist_gradient_boosting": {
                "max_iter": 150,
                "learning_rate": 0.08,
                "max_leaf_nodes": 15,
                "min_samples_leaf": 20,
                "l2_regularization": 1.0,
            },
            "xgboost": {
                "n_estimators": 200,
                "max_depth": 4,
                "learning_rate": 0.08,
                "subsample": 1.0,
                "colsample_bytree": 1.0,
                "min_child_weight": 1.0,
                "reg_lambda": 1.0,
            },
            "threshold": {"min_precision": 0.90, "fallback": 0.5},
        },
        "ood": {
            "range_tolerance_ratio": ood.DEFAULT_RANGE_TOLERANCE_RATIO,
            "isolation_forest": {
                "enabled": True,
                "train_quantile": ood.DEFAULT_IFOREST_QUANTILE,
                "margin": ood.DEFAULT_IFOREST_MARGIN,
                "n_estimators": ood.DEFAULT_IFOREST_ESTIMATORS,
            },
        },
        "evaluation": {
            "enabled": True,
            "bootstrap_samples": evaluate.DEFAULT_N_BOOT,
            "ci_seed": 0,
            "min_labels_per_class": evaluate.MIN_LABELS_PER_CLASS,
        },
    }


_ALLOWED_KEYS: dict[tuple[str, ...], set[str]] = {
    (): {
        "run_name", "dataset_id", "artifact_type", "model_key", "model_version", "seed",
        "registry_path", "output_dir", "dataset", "model", "ood", "evaluation",
    },
    ("dataset",): {
        "synthetic", "train_end", "validation_end", "train_fraction", "validation_fraction",
        "isolate_groups", "deduplicate",
    },
    ("dataset", "synthetic"): {"rows", "seed", "start_date", "span_days"},
    ("model",): {
        "family", "calibration", "tfidf", "logistic_regression", "hist_gradient_boosting",
        "xgboost", "threshold",
    },
    ("model", "calibration"): {"method", "cv_folds"},
    ("model", "tfidf"): {"enabled", "max_features", "ngram_range", "min_df", "sublinear_tf"},
    ("model", "logistic_regression"): {"C", "max_iter", "class_weight"},
    ("model", "hist_gradient_boosting"): {
        "max_iter", "learning_rate", "max_leaf_nodes", "min_samples_leaf", "l2_regularization",
    },
    ("model", "xgboost"): {
        "n_estimators", "max_depth", "learning_rate", "subsample", "colsample_bytree",
        "min_child_weight", "reg_lambda",
    },
    ("model", "threshold"): {"min_precision", "fallback"},
    ("ood",): {"range_tolerance_ratio", "isolation_forest"},
    ("ood", "isolation_forest"): {"enabled", "train_quantile", "margin", "n_estimators"},
    ("evaluation",): {"enabled", "bootstrap_samples", "ci_seed", "min_labels_per_class"},
}


def _deep_merge(base: Mapping[str, Any], override: Mapping[str, Any], path: tuple[str, ...] = ()) -> dict[str, Any]:
    result = copy.deepcopy(dict(base))
    allowed = _ALLOWED_KEYS.get(path)
    for key, value in override.items():
        if allowed is not None and key not in allowed:
            location = ".".join(path) if path else "<root>"
            raise TrainingError(f"unknown config key {key!r} at {location}")
        if isinstance(value, Mapping) and isinstance(result.get(key), Mapping):
            result[key] = _deep_merge(result[key], value, path + (key,))
        else:
            result[key] = copy.deepcopy(value)
    return result


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise TrainingError(f"{name} must be a boolean")
    return value


def _require_number(value: Any, name: str, *, low: float | None = None, high: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TrainingError(f"{name} must be a number")
    number = float(value)
    if low is not None and number < low:
        raise TrainingError(f"{name} must be >= {low}")
    if high is not None and number > high:
        raise TrainingError(f"{name} must be <= {high}")
    return number


def resolve_config(overrides: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Merge overrides onto defaults and validate the configuration."""
    base = default_config("url")
    if overrides:
        if not isinstance(overrides, Mapping):
            raise TrainingError("config must be a mapping")
        # Merge against a permissive base first so artifact_type switches also switch defaults.
        art_type_raw = overrides.get("artifact_type", base["artifact_type"])
        try:
            art_type = features.normalize_artifact_type(art_type_raw)
        except ValueError as exc:
            raise TrainingError(str(exc)) from exc
        base = default_config(art_type)
        if "output_dir" not in overrides:
            # Keep default output path aligned with the requested artifact type.
            base["output_dir"] = f"artifacts/demo-synthetic/{art_type}-baseline"
        base["run_name"] = f"{art_type}-baseline-synthetic"
        config = _deep_merge(base, overrides)
    else:
        config = base

    try:
        config["artifact_type"] = features.normalize_artifact_type(config["artifact_type"])
    except ValueError as exc:
        raise TrainingError(str(exc)) from exc
    if not isinstance(config.get("run_name"), str) or not config["run_name"].strip():
        raise TrainingError("run_name must be a non-empty string")
    if not isinstance(config.get("dataset_id"), str) or not config["dataset_id"].strip():
        raise TrainingError("dataset_id must be a non-empty string")
    if not isinstance(config.get("output_dir"), str) or not config["output_dir"].strip():
        raise TrainingError("output_dir must be a non-empty string")
    if not isinstance(config.get("registry_path"), str) or not config["registry_path"].strip():
        raise TrainingError("registry_path must be a non-empty string")
    if not isinstance(config.get("model_version"), str) or not config["model_version"].strip():
        raise TrainingError("model_version must be a non-empty string")
    if config.get("model_key") is not None and (not isinstance(config["model_key"], str) or not config["model_key"].strip()):
        raise TrainingError("model_key must be null or a non-empty string")
    if isinstance(config.get("seed"), bool) or not isinstance(config.get("seed"), int):
        raise TrainingError("seed must be an integer")

    ds = config["dataset"]
    synth = ds["synthetic"]
    if isinstance(synth.get("rows"), bool) or not isinstance(synth.get("rows"), int) or synth["rows"] < 12:
        raise TrainingError("dataset.synthetic.rows must be an integer >= 12")
    if isinstance(synth.get("seed"), bool) or not isinstance(synth.get("seed"), int):
        raise TrainingError("dataset.synthetic.seed must be an integer")
    if isinstance(synth.get("span_days"), bool) or not isinstance(synth.get("span_days"), int) or synth["span_days"] < 3:
        raise TrainingError("dataset.synthetic.span_days must be an integer >= 3")
    try:
        datasets.parse_timestamp(synth.get("start_date"))
    except datasets.DatasetError as exc:
        raise TrainingError(f"dataset.synthetic.start_date invalid: {exc}") from exc
    _require_number(ds.get("train_fraction"), "dataset.train_fraction", low=0.01, high=0.98)
    _require_number(ds.get("validation_fraction"), "dataset.validation_fraction", low=0.01, high=0.98)
    if float(ds["train_fraction"]) + float(ds["validation_fraction"]) >= 1.0:
        raise TrainingError("dataset.train_fraction + dataset.validation_fraction must be < 1.0")
    _require_bool(ds.get("isolate_groups"), "dataset.isolate_groups")
    _require_bool(ds.get("deduplicate"), "dataset.deduplicate")
    train_end, validation_end = ds.get("train_end"), ds.get("validation_end")
    if (train_end is None) != (validation_end is None):
        raise TrainingError("dataset.train_end and dataset.validation_end must both be null or both be set")
    if train_end is not None:
        try:
            if not datasets.parse_timestamp(train_end) < datasets.parse_timestamp(validation_end):
                raise TrainingError("dataset.train_end must be earlier than dataset.validation_end")
        except datasets.DatasetError as exc:
            raise TrainingError(f"invalid dataset cutoffs: {exc}") from exc

    model = config["model"]
    if model.get("family") not in MODEL_FAMILIES:
        raise TrainingError(f"model.family must be one of {MODEL_FAMILIES}")
    cal = model["calibration"]
    if cal.get("method") not in CALIBRATION_METHODS:
        raise TrainingError(f"model.calibration.method must be one of {CALIBRATION_METHODS}")
    if isinstance(cal.get("cv_folds"), bool) or not isinstance(cal.get("cv_folds"), int) or cal["cv_folds"] < 2:
        raise TrainingError("model.calibration.cv_folds must be an integer >= 2")
    tfidf = model["tfidf"]
    _require_bool(tfidf.get("enabled"), "model.tfidf.enabled")
    if isinstance(tfidf.get("max_features"), bool) or not isinstance(tfidf.get("max_features"), int) or tfidf["max_features"] < 1:
        raise TrainingError("model.tfidf.max_features must be a positive integer")
    if isinstance(tfidf.get("min_df"), bool) or not isinstance(tfidf.get("min_df"), int) or tfidf["min_df"] < 1:
        raise TrainingError("model.tfidf.min_df must be a positive integer")
    ngram = tfidf.get("ngram_range")
    if (
        not isinstance(ngram, (list, tuple))
        or len(ngram) != 2
        or any(isinstance(n, bool) or not isinstance(n, int) or n < 1 for n in ngram)
        or ngram[0] > ngram[1]
    ):
        raise TrainingError("model.tfidf.ngram_range must be [min_n, max_n] with positive ints and min_n <= max_n")
    _require_bool(tfidf.get("sublinear_tf"), "model.tfidf.sublinear_tf")
    lr = model["logistic_regression"]
    _require_number(lr.get("C"), "model.logistic_regression.C", low=1e-6)
    if isinstance(lr.get("max_iter"), bool) or not isinstance(lr.get("max_iter"), int) or lr["max_iter"] < 1:
        raise TrainingError("model.logistic_regression.max_iter must be a positive integer")
    if lr.get("class_weight") not in (None, "balanced"):
        raise TrainingError("model.logistic_regression.class_weight must be null or 'balanced'")
    hgb = model["hist_gradient_boosting"]
    if isinstance(hgb.get("max_iter"), bool) or not isinstance(hgb.get("max_iter"), int) or hgb["max_iter"] < 1:
        raise TrainingError("model.hist_gradient_boosting.max_iter must be a positive integer")
    for key in ("learning_rate", "l2_regularization"):
        _require_number(hgb.get(key), f"model.hist_gradient_boosting.{key}", low=0.0)
    for key in ("max_leaf_nodes", "min_samples_leaf"):
        if isinstance(hgb.get(key), bool) or not isinstance(hgb.get(key), int) or hgb[key] < 1:
            raise TrainingError(f"model.hist_gradient_boosting.{key} must be a positive integer")
    xgb = model["xgboost"]
    if isinstance(xgb.get("n_estimators"), bool) or not isinstance(xgb.get("n_estimators"), int) or xgb["n_estimators"] < 1:
        raise TrainingError("model.xgboost.n_estimators must be a positive integer")
    if isinstance(xgb.get("max_depth"), bool) or not isinstance(xgb.get("max_depth"), int) or xgb["max_depth"] < 1:
        raise TrainingError("model.xgboost.max_depth must be a positive integer")
    _require_number(xgb.get("learning_rate"), "model.xgboost.learning_rate", low=1e-6)
    for key in ("subsample", "colsample_bytree"):
        _require_number(xgb.get(key), f"model.xgboost.{key}", low=0.01, high=1.0)
    for key in ("min_child_weight", "reg_lambda"):
        _require_number(xgb.get(key), f"model.xgboost.{key}", low=0.0)
    thr = model["threshold"]
    _require_number(thr.get("min_precision"), "model.threshold.min_precision", low=0.0, high=1.0)
    _require_number(thr.get("fallback"), "model.threshold.fallback", low=0.0, high=1.0)

    ood_cfg = config["ood"]
    _require_number(ood_cfg.get("range_tolerance_ratio"), "ood.range_tolerance_ratio", low=0.0, high=1.0)
    iso = ood_cfg["isolation_forest"]
    _require_bool(iso.get("enabled"), "ood.isolation_forest.enabled")
    _require_number(iso.get("train_quantile"), "ood.isolation_forest.train_quantile", low=0.0, high=0.5)
    _require_number(iso.get("margin"), "ood.isolation_forest.margin", low=0.0, high=10.0)
    if isinstance(iso.get("n_estimators"), bool) or not isinstance(iso.get("n_estimators"), int) or iso["n_estimators"] < 1:
        raise TrainingError("ood.isolation_forest.n_estimators must be a positive integer")

    ev = config["evaluation"]
    _require_bool(ev.get("enabled"), "evaluation.enabled")
    if isinstance(ev.get("bootstrap_samples"), bool) or not isinstance(ev.get("bootstrap_samples"), int) or ev["bootstrap_samples"] < 0:
        raise TrainingError("evaluation.bootstrap_samples must be a non-negative integer")
    if isinstance(ev.get("ci_seed"), bool) or not isinstance(ev.get("ci_seed"), int):
        raise TrainingError("evaluation.ci_seed must be an integer")
    if isinstance(ev.get("min_labels_per_class"), bool) or not isinstance(ev.get("min_labels_per_class"), int) or ev["min_labels_per_class"] < 1:
        raise TrainingError("evaluation.min_labels_per_class must be a positive integer")
    return config


def load_config(path: str | Path) -> dict[str, Any]:
    """Load, merge and validate a YAML training config."""
    config_path = Path(path)
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TrainingError(f"cannot read config {config_path}: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise TrainingError(f"config {config_path} is not valid YAML: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise TrainingError(f"config {config_path} must be a YAML mapping")
    return resolve_config(raw)


# --------------------------------------------------------------------------------------
# Data preparation
# --------------------------------------------------------------------------------------


def _prepare_dataset(
    config: Mapping[str, Any],
    registry: Mapping[str, Any],
) -> dict[str, Any]:
    artifact_type = config["artifact_type"]
    entry = datasets.get_dataset_entry(registry, config["dataset_id"])
    entry_errors = datasets.validate_dataset_entry(entry)
    if entry_errors:
        raise TrainingError("dataset entry is invalid: " + "; ".join(entry_errors))
    ds_cfg = config["dataset"]
    if entry.get("kind") == "synthetic_demo":
        generator = entry.get("generator") or {}
        synth_cfg = ds_cfg.get("synthetic") or {}
        synthetic_parameters = {
            "rows": int(synth_cfg.get("rows", generator.get("rows", datasets.DEFAULT_SYNTHETIC_ROWS))),
            "seed": int(synth_cfg.get("seed", generator.get("seed", datasets.DEFAULT_SYNTHETIC_SEED))),
            "start_date": datasets.format_timestamp(datasets.parse_timestamp(synth_cfg.get("start_date", generator.get("start_date", datasets.DEFAULT_SYNTHETIC_START)))),
            "span_days": int(synth_cfg.get("span_days", generator.get("span_days", datasets.DEFAULT_SYNTHETIC_SPAN_DAYS))),
        }
        raw_records = datasets.generate_synthetic_records(artifact_type, **synthetic_parameters)
        records = datasets.parse_records(raw_records, artifact_type=artifact_type, context="synthetic dataset")
        return {
            "entry": entry,
            "records": records,
            "synthetic_parameters": synthetic_parameters,
            "record_count": len(records),
        }
    reasons = datasets.production_eligibility_reasons(entry)
    if reasons:
        raise TrainingError(
            f"refusing to train on dataset {entry.get('id')!r}: " + "; ".join(reasons)
        )
    base_dir = Path(config["registry_path"]).parent
    records = datasets.load_real_dataset_records(entry, artifact_type=artifact_type, base_dir=base_dir)
    return {
        "entry": entry,
        "records": records,
        "synthetic_parameters": None,
        "record_count": len(records),
    }


def _build_model_matrices(
    artifact_type: str,
    split: datasets.TemporalSplit,
    config: Mapping[str, Any],
    *,
    tfidf_applied: bool,
) -> dict[str, Any]:
    """Extract features + optional TF-IDF view. Fits TF-IDF on train texts only."""
    names = features.feature_names(artifact_type)
    extracted = {
        "train": [features.extract(artifact_type, r["artifact"]) for r in split.train],
        "validation": [features.extract(artifact_type, r["artifact"]) for r in split.validation],
        "test": [features.extract(artifact_type, r["artifact"]) for r in split.test],
    }
    numeric = {
        part: np.asarray([e.feature_vector for e in items], dtype=float)
        for part, items in extracted.items()
    }
    vectorizer: TfidfVectorizer | None = None
    tfidf_summary: dict[str, Any] = {"applied": False}
    if tfidf_applied:
        tfidf_cfg = config["model"]["tfidf"]
        vectorizer = TfidfVectorizer(
            max_features=int(tfidf_cfg["max_features"]),
            ngram_range=(int(tfidf_cfg["ngram_range"][0]), int(tfidf_cfg["ngram_range"][1])),
            min_df=int(tfidf_cfg["min_df"]),
            sublinear_tf=bool(tfidf_cfg["sublinear_tf"]),
            lowercase=True,
            dtype=np.float64,
        )
        train_texts = [e.model_text for e in extracted["train"]]
        vectorizer.fit(train_texts)
        tfidf_summary = {
            "applied": True,
            "max_features": int(tfidf_cfg["max_features"]),
            "ngram_range": [int(tfidf_cfg["ngram_range"][0]), int(tfidf_cfg["ngram_range"][1])],
            "min_df": int(tfidf_cfg["min_df"]),
            "sublinear_tf": bool(tfidf_cfg["sublinear_tf"]),
            "vocabulary_size": int(len(vectorizer.vocabulary_)),
            "fit_on": "train_split_only",
        }
    matrices: dict[str, Any] = {}
    for part, items in extracted.items():
        if vectorizer is not None:
            text_matrix = vectorizer.transform([e.model_text for e in items])
            matrices[part] = sparse.hstack([sparse.csr_matrix(numeric[part]), text_matrix], format="csr")
        else:
            matrices[part] = numeric[part]
    return {
        "feature_names": names,
        "numeric": numeric,
        "matrices": matrices,
        "vectorizer": vectorizer,
        "tfidf_summary": tfidf_summary,
        "language_hints": {
            part: [e.language_hint for e in items] for part, items in extracted.items()
        },
    }


def _make_base_estimator(config: Mapping[str, Any], artifact_type: str, tfidf_applied: bool) -> Any:
    family = config["model"]["family"]
    seed = int(config["seed"])
    if family == "logistic_regression":
        lr_cfg = config["model"]["logistic_regression"]
        return Pipeline([
            ("scaler", StandardScaler(with_mean=not tfidf_applied, with_std=True)),
            ("clf", LogisticRegression(
                C=float(lr_cfg["C"]),
                max_iter=int(lr_cfg["max_iter"]),
                class_weight=lr_cfg.get("class_weight"),
                solver="lbfgs",
                random_state=seed,
            )),
        ])
    if family == "hist_gradient_boosting":
        cfg = config["model"]["hist_gradient_boosting"]
        return HistGradientBoostingClassifier(
            max_iter=int(cfg["max_iter"]),
            learning_rate=float(cfg["learning_rate"]),
            max_leaf_nodes=int(cfg["max_leaf_nodes"]),
            min_samples_leaf=int(cfg["min_samples_leaf"]),
            l2_regularization=float(cfg["l2_regularization"]),
            early_stopping=False,
            random_state=seed,
        )
    if family == "xgboost":
        try:
            from xgboost import XGBClassifier  # type: ignore[import-not-found]
        except Exception as exc:  # noqa: BLE001
            raise TrainingError(
                "model.family='xgboost' requires the optional xgboost extra; install it with "
                "`pip install -e \".[xgboost]\"` (not installed in this environment)."
            ) from exc
        cfg = config["model"]["xgboost"]
        return XGBClassifier(
            n_estimators=int(cfg["n_estimators"]),
            max_depth=int(cfg["max_depth"]),
            learning_rate=float(cfg["learning_rate"]),
            subsample=float(cfg["subsample"]),
            colsample_bytree=float(cfg["colsample_bytree"]),
            min_child_weight=float(cfg["min_child_weight"]),
            reg_lambda=float(cfg["reg_lambda"]),
            eval_metric="logloss",
            tree_method="hist",
            random_state=seed,
            n_jobs=1,
        )
    raise TrainingError(f"unsupported model family {family!r}")


def _positive_proba(estimator: Any, matrix: Any) -> np.ndarray:
    proba = estimator.predict_proba(matrix)
    classes = list(estimator.classes_)
    if 1 not in classes or 0 not in classes:
        raise TrainingError("estimator was fitted without both classes 0 and 1")
    return np.asarray(proba[:, classes.index(1)], dtype=float)


def _class_counts(records: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    positives = sum(1 for r in records if int(r["label"]) == 1)
    negatives = len(records) - positives
    return positives, negatives


# --------------------------------------------------------------------------------------
# Training
# --------------------------------------------------------------------------------------


def train_model(
    config: Mapping[str, Any] | None = None,
    *,
    registry_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run the full training pipeline and write artifact, metadata, metrics and model card.

    Returns a summary dict containing paths plus loaded JSON documents. Synthetic data
    never yields ``production_ready``; ``deployment_status`` is always ``not_deployed``.
    """
    resolved = resolve_config(config or {})
    if registry_path is not None:
        resolved["registry_path"] = str(registry_path)
    cfg = resolved
    artifact_type = cfg["artifact_type"]
    family = cfg["model"]["family"]
    output_dir = Path(cfg["output_dir"])

    registry_file = Path(cfg["registry_path"])
    try:
        registry = datasets.load_registry(registry_file)
    except datasets.DatasetError as exc:
        raise TrainingError(str(exc)) from exc
    registry_validation = datasets.validate_registry(registry, base_dir=registry_file.parent)
    if not registry_validation.valid:
        raise TrainingError("dataset registry is invalid: " + "; ".join(registry_validation.errors))

    prepared = _prepare_dataset(cfg, registry)
    entry = prepared["entry"]
    records = prepared["records"]
    ds_cfg = cfg["dataset"]
    train_end, validation_end = ds_cfg.get("train_end"), ds_cfg.get("validation_end")
    if train_end is None:
        train_end, validation_end = datasets.derive_time_cutoffs(
            records,
            train_fraction=float(ds_cfg["train_fraction"]),
            validation_fraction=float(ds_cfg["validation_fraction"]),
        )
    split = datasets.split_time_separated(
        records,
        artifact_type=artifact_type,
        train_end=train_end,
        validation_end=validation_end,
        isolate_groups=bool(ds_cfg["isolate_groups"]),
        deduplicate=bool(ds_cfg["deduplicate"]),
    )
    train_counts = _class_counts(split.train)
    val_counts = _class_counts(split.validation)
    cv_folds = int(cfg["model"]["calibration"]["cv_folds"])
    if split.train:
        pass
    if min(train_counts) < 1:
        raise TrainingError(f"training split needs both classes, got positives={train_counts[0]} negatives={train_counts[1]}")
    if min(val_counts) < cv_folds:
        raise TrainingError(
            f"calibration/validation split needs at least {cv_folds} rows per class for CalibratedClassifierCV, "
            f"got positives={val_counts[0]} negatives={val_counts[1]}; increase dataset.synthetic.rows"
        )

    # TF-IDF is only used by the linear baseline on text artifact types.
    tfidf_requested = bool(cfg["model"]["tfidf"]["enabled"]) and artifact_type in TEXT_ARTIFACT_TYPES
    tfidf_applied = tfidf_requested and family == "logistic_regression"
    tfidf_note: str | None = None
    if tfidf_requested and not tfidf_applied:
        tfidf_note = f"TF-IDF is only applied to logistic_regression; ignored for family {family!r}."
    elif tfidf_requested and artifact_type == "url":
        tfidf_note = "TF-IDF is not applied to URL artifacts."

    built = _build_model_matrices(artifact_type, split, cfg, tfidf_applied=tfidf_applied)
    y_train = np.asarray([int(r["label"]) for r in split.train], dtype=int)
    y_val = np.asarray([int(r["label"]) for r in split.validation], dtype=int)

    # 1) Base estimator fitted on the training period only.
    base_estimator = _make_base_estimator(cfg, artifact_type, tfidf_applied)
    try:
        base_estimator.fit(built["matrices"]["train"], y_train)
    except Exception as exc:  # noqa: BLE001
        raise TrainingError(f"base estimator training failed: {type(exc).__name__}: {exc}") from exc

    # 2) Calibration on the later validation period with a frozen base estimator.
    cal_cfg = cfg["model"]["calibration"]
    try:
        calibrated = CalibratedClassifierCV(
            estimator=FrozenEstimator(base_estimator),
            method=str(cal_cfg["method"]),
            cv=cv_folds,
        )
        calibrated.fit(built["matrices"]["validation"], y_val)
    except Exception as exc:  # noqa: BLE001
        raise TrainingError(f"probability calibration failed: {type(exc).__name__}: {exc}") from exc

    val_prob = _positive_proba(calibrated, built["matrices"]["validation"])
    threshold_cfg = cfg["model"]["threshold"]
    threshold_selection = evaluate.select_threshold(
        y_val,
        val_prob,
        min_precision=float(threshold_cfg["min_precision"]),
        fallback=float(threshold_cfg["fallback"]),
    )
    threshold = float(threshold_selection["threshold"])
    validation_metrics = evaluate.compute_metrics(y_val, val_prob, threshold)
    validation_ece = validation_metrics.get("ece")

    # 3) OOD detector fitted on numeric training features only.
    ood_cfg = cfg["ood"]
    iso_cfg = ood_cfg["isolation_forest"]
    ood_state, ood_models = ood.fit_ood_detector(
        built["numeric"]["train"],
        built["feature_names"],
        seed=int(cfg["seed"]),
        range_tolerance_ratio=float(ood_cfg["range_tolerance_ratio"]),
        iforest_quantile=float(iso_cfg["train_quantile"]),
        iforest_margin=float(iso_cfg["margin"]),
        n_estimators=int(iso_cfg["n_estimators"]),
        enable_isolation_forest=bool(iso_cfg["enabled"]),
    )

    # 4) Save bundle + checksum + initial metadata so evaluation can reload and verify it.
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_file = "model.joblib"
    artifact_path = output_dir / artifact_file
    trained_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    bundle = {
        "bundle_schema": inference.BUNDLE_SCHEMA,
        "artifact_type": artifact_type,
        "feature_schema_version": features.FEATURE_SCHEMA_VERSION,
        "lexicon_version": features.LEXICON_VERSION,
        "feature_names": built["feature_names"],
        "model_family": family,
        "estimator": calibrated,
        "vectorizer": built["vectorizer"],
        "tfidf_applied": tfidf_applied,
        "ood_state": ood_state,
        "ood_models": ood_models,
        "trained_at": trained_at,
        "trained_on": "synthetic_demo" if prepared["synthetic_parameters"] is not None else "real_world",
        "package_version": PACKAGE_VERSION,
        "python_version": platform.python_version(),
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
    }
    joblib.dump(bundle, artifact_path, compress=0)
    artifact_sha256 = inference.sha256_file(artifact_path)
    artifact_size = artifact_path.stat().st_size
    (output_dir / "model.sha256").write_text(artifact_sha256 + "\n", encoding="utf-8")

    is_synthetic = prepared["synthetic_parameters"] is not None
    model_key = cfg.get("model_key") or DEFAULT_MODEL_KEYS[artifact_type]
    version = str(cfg["model_version"])
    version_note: str | None = None
    if is_synthetic and "synthetic" not in version.lower():
        version_note = "Synthetic demo models are version-suffixed '-synthetic' automatically."
        version = f"{version}{SYNTHETIC_VERSION_SUFFIX}"
    elif not is_synthetic:
        version_note = "Real-dataset training is implemented but no licensed dataset is available; this path is untested on real data."

    seen_timestamps = [datasets.parse_timestamp(r["observed_at"]) for r in split.train + split.validation]
    training_cutoff = datasets.format_timestamp(max(seen_timestamps)) if seen_timestamps else None
    dataset_reasons = datasets.production_eligibility_reasons(entry)
    if is_synthetic and not dataset_reasons:
        dataset_reasons = ["dataset is synthetic demo data (pipeline tests only)"]

    framework = "xgboost" if family == "xgboost" else "scikit-learn"
    warnings: list[str] = []
    if is_synthetic:
        warnings.append(datasets.SYNTHETIC_WARNING)
    if tfidf_note:
        warnings.append(tfidf_note)
    if version_note and is_synthetic:
        warnings.append(version_note)
    if not dataset_reasons:
        warnings.append(
            "Dataset metadata is production-eligible, but this harness never activates or deploys models; "
            "human approval and a model registry update are still required."
        )

    dataset_meta: dict[str, Any] = {
        **datasets.dataset_context(entry),
        "registry_path": str(registry_file),
        "record_count": prepared["record_count"],
        "synthetic_parameters": prepared["synthetic_parameters"],
        "split": {
            "train_end": split.train_end,
            "validation_end": split.validation_end,
            "isolate_groups": bool(ds_cfg["isolate_groups"]),
            "deduplicate": bool(ds_cfg["deduplicate"]),
            "train_fraction": float(ds_cfg["train_fraction"]),
            "validation_fraction": float(ds_cfg["validation_fraction"]),
            "cutoffs_explicit": ds_cfg.get("train_end") is not None,
            "counts": copy.deepcopy(split.summary.get("splits")),
            "duplicates_removed": split.summary.get("duplicates_removed"),
            "group_leakage_removed": copy.deepcopy(split.summary.get("group_leakage_removed")),
            "test_set_sha256": split.summary.get("test_set_sha256"),
        },
    }
    if is_synthetic:
        dataset_meta["synthetic_warning"] = datasets.SYNTHETIC_WARNING

    metadata: dict[str, Any] = {
        "schema": METADATA_SCHEMA,
        "model_key": model_key,
        "model_version": version,
        "version_note": version_note,
        "run_name": cfg["run_name"],
        "model_family": family,
        "framework": framework,
        "framework_versions": {
            "scikit-learn": sklearn.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
            "python": platform.python_version(),
            "phishguard-ml": PACKAGE_VERSION,
        },
        "artifact_type": artifact_type,
        "artifact_file": artifact_file,
        "artifact_uri": artifact_file,
        "artifact_sha256": artifact_sha256,
        "artifact_size_bytes": artifact_size,
        "feature_schema_version": features.FEATURE_SCHEMA_VERSION,
        "lexicon_version": features.LEXICON_VERSION,
        "feature_count": len(built["feature_names"]),
        "feature_names": list(built["feature_names"]),
        "tfidf": built["tfidf_summary"],
        "calibration_method": str(cal_cfg["method"]),
        "calibration_description": (
            "CalibratedClassifierCV(method=%s, cv=%d) wrapping FrozenEstimator(base) fitted on the "
            "training period and calibrated on the later time-ordered validation period"
        ) % (str(cal_cfg["method"]), cv_folds),
        "calibration_cv_folds": cv_folds,
        "decision_threshold": threshold,
        "threshold_selection": threshold_selection,
        "validation_ece": validation_ece,
        "validation_diagnostics": {
            "note": "Optimistic: computed on the validation period that was also used for calibration and threshold selection. Not held-out performance.",
            "metrics": validation_metrics,
        },
        "training_cutoff": training_cutoff,
        "trained_at": trained_at,
        "dataset": dataset_meta,
        "ood": {
            "method": ood_state["method"],
            "range_tolerance_ratio": ood_state["range_tolerance_ratio"],
            "isolation_forest": copy.deepcopy(ood_state["isolation_forest"]),
            "language_scope": copy.deepcopy(ood_state["language_scope"]),
            "fitted_on": "numeric features of train split only",
        },
        "intended_use": (
            "Offline research/pipeline validation only; synthetic demo model for checking the ML harness."
            if is_synthetic
            else "Offline research baseline for the stated artifact type; production use requires approval."
        ),
        "out_of_scope": [
            "No production or customer-facing detection use while deployment_status is not_deployed.",
            "Not a verdict or overall risk score; ML probability is one evidence category (ml_classifier).",
            "Not validated for languages, artifact formats or attack families absent from the training data.",
            "Not for file/QR artifacts directly (QR URLs may use the URL model; files out of scope here).",
        ],
        "registry": {
            "is_active": False,
            "approved": False,
            "approver": None,
            "approved_at": None,
            "deployment_status": "not_deployed",
            "production_eligibility": {
                "eligible": len(dataset_reasons) == 0,
                "dataset_reasons": dataset_reasons,
                "gates_passed": None,
                "ready_for_human_approval": False,
                "note": "Evaluation gates are assessed by evaluation.json and metrics.json; training never activates a model.",
            },
        },
        "deployment_status": "not_deployed",
        "synthetic": is_synthetic,
        "synthetic_warning": datasets.SYNTHETIC_WARNING if is_synthetic else None,
        "warnings": list(warnings),
        "config_snapshot": copy.deepcopy(dict(cfg)),
        "model_card_file": "model_card.md",
        "metrics_file": "metrics.json",
        "evaluation_file": "evaluation.json" if cfg["evaluation"]["enabled"] else None,
        "license_notes": (
            "Synthetic demo output generated in-repo (CC0-1.0 for generated strings). "
            "No third-party or customer data was used."
            if is_synthetic
            else "See dataset registry entry for license terms."
        ),
    }

    # Write initial metadata (evaluation reads it to reconstruct the test split).
    metadata_path = output_dir / "metadata.json"
    _write_json(metadata_path, metadata)

    evaluation_report: dict[str, Any] | None = None
    evaluation_error: str | None = None
    if cfg["evaluation"]["enabled"]:
        try:
            evaluation_report = evaluate.evaluate_artifact(
                output_dir,
                registry_path=registry_file,
                n_boot=int(cfg["evaluation"]["bootstrap_samples"]),
                ci_seed=int(cfg["evaluation"]["ci_seed"]),
                min_per_class=int(cfg["evaluation"]["min_labels_per_class"]),
            )
        except Exception as exc:  # noqa: BLE001
            evaluation_error = f"{type(exc).__name__}: {exc}"
            warnings.append(f"Evaluation step did not complete: {evaluation_error}")
            metadata["warnings"] = list(warnings)
        else:
            evaluate.write_report(evaluation_report, output_dir / "evaluation.json")
            gates = evaluation_report.get("promotion_gates", {})
            metadata["registry"]["production_eligibility"].update({
                "gates_passed": bool(gates.get("all_gates_passed")),
                "ready_for_human_approval": bool(
                    gates.get("production_eligible") and not is_synthetic and not dataset_reasons
                ),
                "gates": copy.deepcopy(gates.get("gates")),
                "all_gates_passed": bool(gates.get("all_gates_passed")),
                "production_eligible": bool(gates.get("production_eligible")),
                "evaluation_status": evaluation_report.get("evaluation_status"),
                "note": (
                    "Passing draft gates + dataset eligibility is necessary but not sufficient for production. "
                    "Training never activates or deploys models; human approval and a registry update are required."
                ),
            })
            metadata["evaluation"] = {
                "status": evaluation_report.get("evaluation_status"),
                "file": "evaluation.json",
                "held_out_time_separated_test": True,
                "test_set_sha256": evaluation_report.get("split", {}).get("reconstructed_test_set_sha256"),
                "test_set_verified": evaluation_report.get("split", {}).get("test_set_verified"),
                "labels": copy.deepcopy(evaluation_report.get("labels")),
                "metrics": _metric_subset(evaluation_report.get("metrics") or {}),
                "metrics_with_abstention": _metric_subset(evaluation_report.get("metrics_with_abstention") or {}),
                "synthetic": bool(evaluation_report.get("synthetic")),
            }
            # Critical safety invariant: synthetic/unaudited models are never production_ready.
            metadata["deployment_status"] = "not_deployed"
            metadata["registry"]["is_active"] = False
            metadata["registry"]["approved"] = False

    # Registry-row preview mirroring model_versions columns (docs/04 §3.2).
    test_metrics = (metadata.get("evaluation") or {}).get("metrics") or {}
    metadata["registry_preview"] = {
        "model_key": model_key,
        "version": version,
        "artifact_uri": artifact_file,
        "artifact_sha256": artifact_sha256,
        "framework": framework,
        "feature_schema_version": features.FEATURE_SCHEMA_VERSION,
        "training_cutoff": training_cutoff,
        "metrics": copy.deepcopy(test_metrics),
        "calibration_method": str(cal_cfg["method"]),
        "decision_threshold": threshold,
        "is_active": False,
        "note": "Preview only; not inserted into any database. Activation requires a separate approved registry update.",
    }
    _write_json(metadata_path, metadata)

    # Metrics document.
    metrics_doc: dict[str, Any] = {
        "schema": METRICS_SCHEMA,
        "model_key": model_key,
        "model_version": version,
        "artifact_sha256": artifact_sha256,
        "synthetic": is_synthetic,
        "synthetic_warning": datasets.SYNTHETIC_WARNING if is_synthetic else None,
        "deployment_status": "not_deployed",
        "trained_at": trained_at,
        "training_cutoff": training_cutoff,
        "dataset": {
            "id": entry.get("id"),
            "kind": entry.get("kind"),
            "is_synthetic": is_synthetic,
            "license": copy.deepcopy(entry.get("license")),
            "provenance_status": (entry.get("provenance") or {}).get("status"),
            "label_source": copy.deepcopy(entry.get("label_source")),
        },
        "split": {
            "train_end": split.train_end,
            "validation_end": split.validation_end,
            "counts": copy.deepcopy(split.summary.get("splits")),
            "duplicates_removed": split.summary.get("duplicates_removed"),
            "group_leakage_removed": copy.deepcopy(split.summary.get("group_leakage_removed")),
            "test_set_sha256": split.summary.get("test_set_sha256"),
        },
        "threshold": threshold,
        "threshold_selection": threshold_selection,
        "calibration_method": str(cal_cfg["method"]),
        "validation_diagnostics": {
            "optimistic": True,
            "note": "Validation period was used for calibration and threshold selection; not held-out.",
            "metrics": validation_metrics,
        },
        "held_out_test": {
            "file": "evaluation.json" if evaluation_report is not None else None,
            "status": (evaluation_report or {}).get("evaluation_status") if evaluation_report is not None else "not_run",
            "labels": copy.deepcopy((evaluation_report or {}).get("labels")),
            "metrics": _metric_subset((evaluation_report or {}).get("metrics") or {}) if evaluation_report is not None else None,
            "metrics_with_abstention": _metric_subset((evaluation_report or {}).get("metrics_with_abstention") or {}) if evaluation_report is not None else None,
            "promotion_gates": copy.deepcopy((evaluation_report or {}).get("promotion_gates")),
        },
        "production_eligibility": copy.deepcopy(metadata["registry"]["production_eligibility"]),
        "evaluation_error": evaluation_error,
        "warnings": list(warnings),
    }
    _write_json(output_dir / "metrics.json", metrics_doc)

    model_card = render_model_card(metadata, metrics_doc, evaluation_report)
    (output_dir / "model_card.md").write_text(model_card, encoding="utf-8")

    if evaluation_error:
        warnings.append(f"evaluation_error={evaluation_error}")
    return {
        "artifact_dir": str(output_dir),
        "model_path": str(artifact_path),
        "metadata_path": str(metadata_path),
        "metrics_path": str(output_dir / "metrics.json"),
        "model_card_path": str(output_dir / "model_card.md"),
        "evaluation_path": str(output_dir / "evaluation.json") if evaluation_report is not None else None,
        "metadata": metadata,
        "metrics": metrics_doc,
        "model_card": model_card,
        "evaluation": evaluation_report,
        "warnings": warnings,
    }


def _metric_subset(metrics: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "n", "positives", "negatives", "tp", "fp", "tn", "fn", "threshold", "precision",
        "recall", "f1", "fpr", "roc_auc", "pr_auc", "brier_score", "ece",
    )
    return {key: metrics.get(key) for key in keys}


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=_json_default) + "\n", encoding="utf-8")


def _json_default(value: Any) -> Any:
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    raise TypeError(f"object of type {type(value).__name__} is not JSON serializable")


# --------------------------------------------------------------------------------------
# Model card rendering
# --------------------------------------------------------------------------------------


def _fmt(value: Any, digits: int = 4, *, percent: bool = False) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, np.integer)):
        return str(int(value))
    if isinstance(value, (float, np.floating)):
        number = float(value)
        if percent:
            return f"{number * 100:.{max(1, digits - 2)}f}%"
        return f"{number:.{digits}f}"
    return str(value)


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_model_card(
    metadata: Mapping[str, Any],
    metrics_doc: Mapping[str, Any],
    evaluation: Mapping[str, Any] | None = None,
) -> str:
    """Render the Markdown model card from metadata, metrics and evaluation report."""
    meta = metadata
    ds = meta.get("dataset") or {}
    reg = meta.get("registry") or {}
    elig = reg.get("production_eligibility") or {}
    is_synthetic = bool(meta.get("synthetic"))
    lines: list[str] = []
    add = lines.append

    add(f"# Model Card: `{meta.get('model_key')}` `{meta.get('model_version')}`")
    add("")
    add(f"**Deployment status: `{meta.get('deployment_status')}`.** This model is not active, not approved and not deployed. "
        "The ML classifier category must remain missing evidence for production investigations until an approved, "
        "active model exists in the registry.")
    add("")
    if is_synthetic:
        add("> **SYNTHETIC DATA WARNING.** This model was trained and evaluated on generated synthetic demo data. "
            "Every metric below validates pipeline plumbing only and is **not** evidence of real-world phishing-detection "
            "performance. Do not cite these numbers as production metrics.")
        add("")
    add(f"_Model card schema: `{MODEL_CARD_SCHEMA}` · generated from artifact metadata and evaluation report._")
    add("")

    add("## 1. Model details")
    add("")
    add("| Field | Value |")
    add("|---|---|")
    for label, value in [
        ("Model key", f"`{meta.get('model_key')}`"),
        ("Model version", f"`{meta.get('model_version')}`"),
        ("Run name", f"`{meta.get('run_name')}`"),
        ("Artifact type", f"`{meta.get('artifact_type')}`"),
        ("Model family", f"`{meta.get('model_family')}`"),
        ("Framework", f"`{meta.get('framework')}`"),
        ("Framework versions", ", ".join(f"{k} {v}" for k, v in (meta.get("framework_versions") or {}).items())),
        ("Feature schema", f"`{meta.get('feature_schema_version')}` (lexicons `{meta.get('lexicon_version')}`)"),
        ("Artifact file / SHA-256", f"`{meta.get('artifact_file')}` / `{meta.get('artifact_sha256')}`"),
        ("Artifact size", f"{meta.get('artifact_size_bytes')} bytes"),
        ("Calibration", f"`{meta.get('calibration_method')}` – {meta.get('calibration_description')}"),
        ("Decision threshold", _fmt(meta.get("decision_threshold"))),
        ("Training cutoff (latest seen timestamp)", f"`{meta.get('training_cutoff')}`"),
        ("Trained at (UTC)", f"`{meta.get('trained_at')}`"),
        ("Intended use", str(meta.get("intended_use"))),
    ]:
        add(f"| {label} | {_md_escape(value)} |")
    add("")

    add("## 2. Intended use")
    add("")
    if is_synthetic:
        add("- Exercise the offline ML harness: feature extraction, temporal split, calibration, thresholding, OOD abstention, evaluation report and checksum-verified inference.")
        add("- Serve as a transparent template for future licensed-data model cards.")
    else:
        add("- Offline research baseline for the stated artifact type; candidate evidence category `ml_classifier` only after approval and activation.")
    add("- ML probability is one evidence category alongside deterministic rules, threat intelligence and sandbox signals; it is never the overall risk score.")
    add("")
    add("## 3. Out-of-scope use")
    add("")
    for item in meta.get("out_of_scope") or []:
        add(f"- {item}")
    add("- Any use while `deployment_status` is not `production_ready` with a named human approver and active registry row.")
    add("")

    add("## 4. Dataset and provenance")
    add("")
    license_obj = ds.get("license") or {}
    provenance = ds.get("provenance") or {}
    label_source = ds.get("label_source") or {}
    add("| Field | Value |")
    add("|---|---|")
    for label, value in [
        ("Dataset id", f"`{ds.get('id')}`"),
        ("Kind / synthetic", f"`{ds.get('kind')}` / {_fmt(ds.get('is_synthetic'))}"),
        ("Status", str(ds.get("status"))),
        ("License", f"{license_obj.get('name')} ({license_obj.get('spdx')}) – commercial_use={license_obj.get('commercial_use')}, redistribution={license_obj.get('redistribution')}"),
        ("Provenance", f"status={provenance.get('status')}, approved_for_training={provenance.get('approved_for_training')}, approved_by={provenance.get('approved_by')}"),
        ("Label source", f"{label_source.get('description')} (method={label_source.get('method')}, human_verified={label_source.get('human_verified')})"),
    ]:
        add(f"| {label} | {_md_escape(value)} |")
    add("")
    split = ds.get("split") or {}
    counts = split.get("counts") or {}
    add("### Temporal split (older train → later validation/calibration → latest test)")
    add("")
    add(f"Cutoffs: train ≤ `{split.get('train_end')}`; validation ≤ `{split.get('validation_end')}`; test > `{split.get('validation_end')}`. "
        f"Group isolation: {_fmt(split.get('isolate_groups'))}; deduplication: {_fmt(split.get('deduplicate'))}; "
        f"duplicates removed: {split.get('duplicates_removed')}; group-leakage rows removed: {split.get('group_leakage_removed')}.")
    add("")
    add("| Split | Total | Positives | Negatives | Groups | Earliest | Latest |")
    add("|---|---|---|---|---|---|---|")
    for part in ("train", "validation", "test"):
        c = counts.get(part) or {}
        add(f"| {part} | {c.get('total', 'n/a')} | {c.get('positives', 'n/a')} | {c.get('negatives', 'n/a')} | {c.get('groups', 'n/a')} | {c.get('min_observed_at', 'n/a')} | {c.get('max_observed_at', 'n/a')} |")
    add("")
    if ds.get("synthetic_parameters"):
        add(f"Synthetic generator parameters: `{json.dumps(ds.get('synthetic_parameters'), sort_keys=True)}`.")
        add("")

    add("## 5. Features and preprocessing")
    add("")
    add(f"- {meta.get('feature_count')} deterministic numeric features (`{meta.get('feature_schema_version')}`), extracted offline by `phishguard_ml.features` (no network access). See `docs/feature-spec.md`.")
    tfidf = meta.get("tfidf") or {}
    if tfidf.get("applied"):
        add(f"- TF-IDF on subject+body / message text fitted on the training split only: max_features={tfidf.get('max_features')}, ngram_range={tfidf.get('ngram_range')}, min_df={tfidf.get('min_df')}, sublinear_tf={tfidf.get('sublinear_tf')}, vocabulary={tfidf.get('vocabulary_size')}.")
    else:
        add("- TF-IDF not applied for this model (numeric features only).")
    add(f"- Out-of-distribution detector: `{(meta.get('ood') or {}).get('method')}` (feature-range envelope + Isolation Forest fitted on numeric training features; message models also abstain on language hints outside en/hi/mr/mixed).")
    add("- When OOD is flagged the model abstains: probability is withheld and `ml_classifier` becomes missing evidence.")
    add("")

    add("## 6. Training, calibration and threshold")
    add("")
    add(f"- Base estimator: `{meta.get('model_family')}` fitted on the training split only.")
    add(f"- Calibration: {meta.get('calibration_description')}.")
    ts = meta.get("threshold_selection") or {}
    add(f"- Decision threshold: `{_fmt(meta.get('decision_threshold'))}` selected on the validation split under `{ts.get('constraint')}`; "
        f"constraint met: {_fmt(ts.get('constraint_met'))}; fallback used: {_fmt(ts.get('fallback_used'))}; "
        f"validation precision/recall at threshold: {_fmt(ts.get('validation_precision_at_selected'))} / {_fmt(ts.get('validation_recall_at_selected'))}.")
    val_metrics = ((metrics_doc.get("validation_diagnostics") or {}).get("metrics") or {})
    add(f"- Validation diagnostics (**optimistic**, same period used for calibration and thresholding): "
        f"precision {_fmt(val_metrics.get('precision'))}, recall {_fmt(val_metrics.get('recall'))}, F1 {_fmt(val_metrics.get('f1'))}, "
        f"FPR {_fmt(val_metrics.get('fpr'))}, ROC-AUC {_fmt(val_metrics.get('roc_auc'))}, PR-AUC {_fmt(val_metrics.get('pr_auc'))}, "
        f"ECE {_fmt(val_metrics.get('ece'))}.")
    add("")

    add("## 7. Evaluation (held-out, latest time-separated test period)")
    add("")
    if is_synthetic:
        add("> **SYNTHETIC PIPELINE VALIDATION ONLY.** Numbers below were computed on synthetic data and must not be presented as production metrics.")
        add("")
    if evaluation is None:
        add("Evaluation was not run or did not complete. " + ("See metrics.json for the recorded error." if metrics_doc.get("evaluation_error") else ""))
        if validation_ece is not None:
            add(f"Only optimistic validation ECE ({_fmt(validation_ece)}) is available and is used for model confidence calibration quality.")
        add("")
    else:
        labels = evaluation.get("labels") or {}
        add(f"Evaluation status: `{evaluation.get('evaluation_status')}`. Test rows: {labels.get('total')} "
            f"({labels.get('positives')} positives / {labels.get('negatives')} negatives; minimum {labels.get('min_required_per_class')} per class). "
            f"Test-set digest verified against training: {_fmt((evaluation.get('split') or {}).get('test_set_verified'))}.")
        add("")
        if evaluation.get("evaluation_status") != "ok":
            add(f"**{evaluation.get('status_reason')}** Metrics are therefore not reported.")
            add("")
        else:
            metrics = evaluation.get("metrics") or {}
            cis = evaluation.get("confidence_intervals") or {}
            add(f"Scoring policy for primary metrics: `{evaluation.get('scoring_policy')}` (diagnostic probability for all rows, including OOD rows). "
                "Abstention-aware metrics treat OOD rows as not flagged positive.")
            add("")
            add("| Metric | Value | 95% bootstrap CI |")
            add("|---|---|---|")
            rows = [
                ("Precision", "precision"), ("Recall (TPR)", "recall"), ("F1", "f1"),
                ("False-positive rate", "fpr"), ("ROC-AUC", "roc_auc"), ("PR-AUC (average precision)", "pr_auc"),
                ("Brier score", "brier_score"), ("ECE (confidence, 10 bins)", "ece"),
            ]
            for label, key in rows:
                ci = cis.get(key) or {}
                ci_text = (
                    f"[{_fmt(ci.get('lower'))}, {_fmt(ci.get('upper'))}]"
                    if ci.get("lower") is not None and ci.get("upper") is not None
                    else "n/a"
                )
                add(f"| {label} | {_fmt(metrics.get(key))} | {ci_text} |")
            add("")
            add(f"Confusion at threshold {_fmt(evaluation.get('threshold'))}: TP={metrics.get('tp')}, FP={metrics.get('fp')}, TN={metrics.get('tn')}, FN={metrics.get('fn')}.")
            add("")
            ablation = evaluation.get("abstention") or {}
            aware = evaluation.get("metrics_with_abstention") or {}
            add(f"- OOD/abstention: {ablation.get('n_ood')} of {labels.get('total')} test rows abstained (rate {_fmt(ablation.get('abstention_rate'))}, coverage {_fmt(ablation.get('coverage'))}).")
            add(f"- Abstention-aware precision/recall/FPR: {_fmt(aware.get('precision'))} / {_fmt(aware.get('recall'))} / {_fmt(aware.get('fpr'))}.")
            coverage = evaluation.get("coverage") or {}
            if coverage.get("test_groups") is not None:
                add(f"- Group coverage: {coverage.get('test_groups')} test groups, {coverage.get('unseen_groups_in_test')} unseen in training, unseen-row fraction {_fmt(coverage.get('unseen_group_row_fraction'))}.")
            slices = evaluation.get("slices") or {}
            if slices:
                add("")
                add("Subgroup slices (metrics reported only where the slice has enough labels):")
                add("")
                add("| Attribute | Value | n | Pos | Neg | Status | Precision | Recall |")
                add("|---|---|---|---|---|---|---|---|")
                for key in sorted(slices):
                    for value in sorted(slices[key]):
                        item = slices[key][value]
                        m = item.get("metrics") or {}
                        add(f"| {_md_escape(key)} | {_md_escape(value)} | {item.get('n')} | {item.get('positives')} | {item.get('negatives')} | {_md_escape(item.get('status'))} | {_fmt(m.get('precision'))} | {_fmt(m.get('recall'))} |")
            add("")
            gates = evaluation.get("promotion_gates") or {}
            add("### Promotion gate assessment (draft gates; never auto-activated)")
            add("")
            add("| Gate | Passed | Value | Threshold / requirement |")
            add("|---|---|---|---|")
            for gate in gates.get("gates") or []:
                add(f"| {_md_escape(gate.get('name'))} | {_fmt(gate.get('passed'))} | {_md_escape(_fmt(gate.get('value')))} | {_md_escape(gate.get('threshold'))} |")
            add("")
            add(f"All draft gates passed: {_fmt(gates.get('all_gates_passed'))}. Production eligible: {_fmt(gates.get('production_eligible'))}. "
                + ("Reasons: " + "; ".join(gates.get("dataset_eligibility_reasons") or []) + "." if gates.get("dataset_eligibility_reasons") else ""))
            add("")
        _ = add

    add("## 8. Limitations and risks")
    add("")
    if is_synthetic:
        add("- **Synthetic data only.** Templates and generator-intrinsic labels make the task far easier than reality; metrics are not transferable to real phishing.")
        add("- The synthetic generator may emit domain-like strings that resemble real brands or TLDs; they are fabricated offline strings, never fetched, and contain no real user data.")
    add("- Feature extraction uses heuristic lexicons, a naive last-two-label registrable-domain approximation (no Public Suffix List) and simple URL parsing; obfuscated or non-Latin-script URLs are not fully covered.")
    add("- Email `Authentication-Results` values are parsed as untrusted claim features only; core SPF/DKIM/DMARC verification belongs to the detection pipeline, not this model.")
    add("- Message language detection is a transparent script/lexical heuristic (`en`/`hi`/`mr`/`mixed`/`other`/`unknown`), not a trained language identifier.")
    add("- TF-IDF covers train-period vocabulary only; unseen tokens are ignored by the linear text model. Only numeric features participate in the OOD detector.")
    add("- Confidence intervals resample rows and ignore group/campaign correlation; slices with few labels are marked insufficient rather than estimated.")
    add("- Calibration quality used in `model_confidence` comes from the validation period used for calibration and is therefore optimistic; held-out ECE is reported separately in the evaluation report.")
    add("- No drift monitoring, adversarial robustness evaluation, fairness audit across demographics, or real-world human review has been performed.")
    add("")

    add("## 9. Privacy and data handling")
    add("")
    if is_synthetic:
        add("- No customer data, no real emails/messages/URLs from users, and no third-party corpus were used. All artifacts were generated by the seeded in-repo generator and labelled synthetic.")
    else:
        add("- Training uses only registry-approved data with documented license and provenance; customer artifacts require explicit opt-in and de-identification.")
    add("- Raw artifacts are not stored by the inference function; it is a pure feature-extraction + scoring call. Model artifacts are integrity-checked with SHA-256 before loading.")
    add("")

    add("## 10. Deployment, approval and registry status")
    add("")
    add(f"- `deployment_status`: `{meta.get('deployment_status')}`")
    add(f"- `is_active`: {_fmt(reg.get('is_active'))}; `approved`: {_fmt(reg.get('approved'))}; `approver`: {reg.get('approver') or 'none'}")
    add(f"- Dataset/production eligibility: {_fmt(elig.get('eligible'))}; gates passed: {_fmt(elig.get('gates_passed'))}; ready for human approval: {_fmt(elig.get('ready_for_human_approval'))}")
    if elig.get("dataset_reasons"):
        add("- Ineligibility reasons: " + "; ".join(str(r) for r in elig["dataset_reasons"]) + ".")
    add("- This harness never sets `production_ready`, `is_active=true` or `approved=true`. Activation requires human review, passing the evaluation protocol and an explicit model-registry update.")
    add("- Inference strict mode refuses models that are not active + approved + `production_ready`; the only override is an explicit research flag whose output is labelled `research_only_unapproved`.")
    add("")
    add("Registry preview (`model_versions` columns, docs/04 §3.2):")
    add("")
    add("```json")
    add(json.dumps(meta.get("registry_preview") or {}, indent=2, sort_keys=True))
    add("```")
    add("")

    add("## 11. Reproduction")
    add("")
    add("```bash")
    add("# from ml-models/ with the local venv active")
    add("phishguard-ml validate-dataset --registry datasets/registry.json")
    add(f"phishguard-ml train --config configs/example.yaml   # run_name={meta.get('run_name')}, artifact_type={meta.get('artifact_type')}")
    add(f"phishguard-ml evaluate --artifact-dir {Path(str(meta.get('config_snapshot', {}).get('output_dir', 'artifacts/...'))).as_posix()}")
    add("```")
    add("")
    add("Evaluation is valid only for the recorded dataset version, split cutoffs and artifact SHA-256. Regenerate the model card instead of editing metrics by hand.")
    add("")
    return "\n".join(lines)


__all__ = [
    "CALIBRATION_METHODS",
    "DEFAULT_MODEL_KEYS",
    "METADATA_SCHEMA",
    "METRICS_SCHEMA",
    "MODEL_CARD_SCHEMA",
    "MODEL_FAMILIES",
    "SYNTHETIC_VERSION_SUFFIX",
    "TRAIN_REPORT_SCHEMA",
    "TrainingError",
    "default_config",
    "load_config",
    "render_model_card",
    "resolve_config",
    "train_model",
]
