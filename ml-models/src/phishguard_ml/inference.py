"""Model artifact loading, integrity verification and pure inference for PhishGuard AI.

Trust boundary
--------------
Model artifacts are joblib/pickle files. Only load artifacts from a trusted registry or
object store. This module always verifies the SHA-256 of artifact bytes against signed-off
metadata **before** deserialising anything, and refuses artifacts whose feature schema is
not the one implemented by this package.

Serving approval
----------------
``predict_from_loaded`` / ``predict_artifact`` / ``predict_from_bytes`` are strict by
default: they raise :class:`ModelNotApprovedError` unless metadata says the model is
active, approved by a named approver and ``deployment_status == "production_ready"``.
Training this package never produces such an artifact (synthetic/unaudited models are
``not_deployed``). The explicit ``allow_unapproved=True`` switch exists only for local
research/evaluation (``serving_mode: "research_only_unapproved"``) and its output carries
warnings; backend code must never use it.

OOD behaviour
-------------
When the OOD detector fires, the prediction is ``decision="abstain"`` with
``probability=None``, ``abstain=True`` and ``model_confidence=0.0``. No low-risk score is
ever produced for an input the model does not understand.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np
from scipy import sparse

from . import features, ood

METADATA_SCHEMA = "phishguard.ml.model_metadata.v1"
BUNDLE_SCHEMA = "phishguard.ml.model_bundle.v1"

REQUIRED_METADATA_FIELDS = (
    "schema",
    "model_key",
    "model_version",
    "artifact_type",
    "artifact_file",
    "artifact_sha256",
    "feature_schema_version",
    "decision_threshold",
    "deployment_status",
    "registry",
    "dataset",
    "calibration_method",
    "framework",
)
REQUIRED_BUNDLE_KEYS = (
    "bundle_schema",
    "artifact_type",
    "feature_schema_version",
    "feature_names",
    "estimator",
    "vectorizer",
    "ood_state",
    "ood_models",
)


class ModelError(Exception):
    """Base class for model loading/prediction refusals."""


class ModelLoadError(ModelError):
    """Artifact or metadata is missing, malformed or incompatible."""


class ArtifactChecksumError(ModelLoadError):
    """Artifact bytes do not match the recorded SHA-256."""


class FeatureSchemaMismatchError(ModelLoadError):
    """Artifact feature schema/ordering is incompatible with this package."""


class ModelNotApprovedError(ModelError):
    """Model is not active/approved for serving and strict mode is in effect."""


class ModelInputError(ModelError):
    """The artifact supplied for prediction is not valid input."""


@dataclass(frozen=True)
class LoadedModel:
    """Verified model bundle plus its metadata."""

    metadata: dict[str, Any]
    bundle: dict[str, Any]
    artifact_sha256: str
    artifact_dir: Path | None = None


# --------------------------------------------------------------------------------------
# Integrity helpers
# --------------------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _validate_metadata(metadata: Any) -> dict[str, Any]:
    if not isinstance(metadata, Mapping):
        raise ModelLoadError("model metadata must be a JSON object")
    meta = dict(metadata)
    missing = [field for field in REQUIRED_METADATA_FIELDS if field not in meta]
    if missing:
        raise ModelLoadError(f"model metadata is missing required field(s): {', '.join(missing)}")
    if meta.get("schema") != METADATA_SCHEMA:
        raise ModelLoadError(f"unsupported metadata schema {meta.get('schema')!r}; expected {METADATA_SCHEMA!r}")
    artifact_type = meta.get("artifact_type")
    try:
        normalized_type = features.normalize_artifact_type(artifact_type)
    except ValueError as exc:
        raise ModelLoadError(f"invalid artifact_type in metadata: {artifact_type!r}") from exc
    if normalized_type != artifact_type:
        raise ModelLoadError(f"artifact_type in metadata must be canonical ({normalized_type!r})")
    if not _is_sha256_hex(meta.get("artifact_sha256")):
        raise ModelLoadError("metadata.artifact_sha256 must be a 64-character hex SHA-256")
    artifact_file = meta.get("artifact_file")
    if (
        not isinstance(artifact_file, str)
        or not artifact_file.strip()
        or Path(artifact_file).name != artifact_file
        or artifact_file in {".", ".."}
    ):
        raise ModelLoadError("metadata.artifact_file must be a plain filename (no path components)")
    if not isinstance(meta.get("model_key"), str) or not meta["model_key"].strip():
        raise ModelLoadError("metadata.model_key must be a non-empty string")
    if not isinstance(meta.get("model_version"), str) or not meta["model_version"].strip():
        raise ModelLoadError("metadata.model_version must be a non-empty string")
    threshold = meta.get("decision_threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not (0.0 <= float(threshold) <= 1.0):
        raise ModelLoadError("metadata.decision_threshold must be a number within [0, 1]")
    registry = meta.get("registry")
    if not isinstance(registry, Mapping) or not isinstance(registry.get("is_active"), bool) or not isinstance(registry.get("approved"), bool):
        raise ModelLoadError("metadata.registry must contain boolean is_active and approved flags")
    if not isinstance(meta.get("dataset"), Mapping):
        raise ModelLoadError("metadata.dataset must be an object")
    if meta.get("feature_schema_version") != features.FEATURE_SCHEMA_VERSION:
        raise FeatureSchemaMismatchError(
            f"artifact feature schema {meta.get('feature_schema_version')!r} is incompatible with "
            f"this package's {features.FEATURE_SCHEMA_VERSION!r}"
        )
    return meta


def _validate_bundle(bundle: Any, metadata: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(bundle, dict):
        raise ModelLoadError("model artifact does not contain a bundle dict")
    missing = [key for key in REQUIRED_BUNDLE_KEYS if key not in bundle]
    if missing:
        raise ModelLoadError(f"model bundle is missing required key(s): {', '.join(missing)}")
    if bundle.get("bundle_schema") != BUNDLE_SCHEMA:
        raise ModelLoadError(f"unsupported bundle schema {bundle.get('bundle_schema')!r}; expected {BUNDLE_SCHEMA!r}")
    artifact_type = metadata["artifact_type"]
    if bundle.get("artifact_type") != artifact_type:
        raise ModelLoadError("bundle artifact_type does not match metadata artifact_type")
    if bundle.get("feature_schema_version") != metadata["feature_schema_version"]:
        raise FeatureSchemaMismatchError("bundle feature_schema_version does not match metadata")
    expected_names = features.feature_names(artifact_type)
    if list(bundle.get("feature_names") or []) != expected_names:
        raise FeatureSchemaMismatchError(
            "bundle feature names/order do not match the current feature schema; retrain the model"
        )
    estimator = bundle.get("estimator")
    if not hasattr(estimator, "predict_proba"):
        raise ModelLoadError("bundle estimator does not expose predict_proba")
    classes = getattr(estimator, "classes_", None)
    if classes is None or 1 not in list(classes) or 0 not in list(classes):
        raise ModelLoadError("bundle estimator must be fitted on classes 0 and 1")
    ood_state = bundle.get("ood_state")
    if not isinstance(ood_state, dict) or list(ood_state.get("feature_names") or []) != expected_names:
        raise ModelLoadError("bundle ood_state is missing or does not match the feature schema")
    if not isinstance(bundle.get("ood_models"), dict):
        raise ModelLoadError("bundle ood_models must be a dict")
    vectorizer = bundle.get("vectorizer")
    if vectorizer is not None and not hasattr(vectorizer, "transform"):
        raise ModelLoadError("bundle vectorizer is neither None nor a fitted transformer")
    return bundle


def load_model_bundle_from_bytes(
    metadata: Mapping[str, Any],
    artifact_bytes: bytes,
    *,
    verify_checksum: bool = True,
) -> LoadedModel:
    """Verify + deserialise artifact bytes (pure function; no filesystem access).

    ``verify_checksum=False`` is only for deliberate corruption tests; normal callers must
    leave it at the default ``True``.
    """
    meta = _validate_metadata(metadata)
    if not isinstance(artifact_bytes, (bytes, bytearray, memoryview)):
        raise ModelLoadError("artifact bytes must be bytes-like")
    raw = bytes(artifact_bytes)
    actual = sha256_bytes(raw)
    expected = str(meta["artifact_sha256"]).lower()
    if verify_checksum and actual != expected:
        raise ArtifactChecksumError(
            f"artifact SHA-256 mismatch: expected {expected}, got {actual}"
        )
    try:
        bundle = joblib.load(io.BytesIO(raw))
    except Exception as exc:  # noqa: BLE001 - any deserialisation failure is a load error
        raise ModelLoadError(f"failed to deserialize model artifact: {type(exc).__name__}: {exc}") from exc
    _validate_bundle(bundle, meta)
    return LoadedModel(metadata=meta, bundle=bundle, artifact_sha256=actual, artifact_dir=None)


def load_model_bundle(artifact_dir: str | Path, *, verify_checksum: bool = True) -> LoadedModel:
    """Load ``metadata.json`` + artifact from a directory, verifying checksums first."""
    base = Path(artifact_dir)
    meta_path = base / "metadata.json"
    if not meta_path.is_file():
        raise ModelLoadError(f"metadata.json not found in {base}")
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModelLoadError(f"cannot read metadata.json in {base}: {exc}") from exc
    meta = _validate_metadata(metadata)
    artifact_path = base / str(meta["artifact_file"])
    if not artifact_path.is_file():
        raise ModelLoadError(f"model artifact {meta['artifact_file']!r} not found in {base}")
    try:
        raw = artifact_path.read_bytes()
    except OSError as exc:
        raise ModelLoadError(f"cannot read model artifact {artifact_path}: {exc}") from exc
    actual = sha256_bytes(raw)
    expected = str(meta["artifact_sha256"]).lower()
    if verify_checksum and actual != expected:
        raise ArtifactChecksumError(f"artifact SHA-256 mismatch: expected {expected}, got {actual}")
    sidecar = base / "model.sha256"
    if sidecar.is_file():
        sidecar_value = sidecar.read_text(encoding="utf-8").strip().lower()
        if sidecar_value != actual:
            raise ArtifactChecksumError(
                f"model.sha256 sidecar mismatch: sidecar {sidecar_value or '<empty>'}, actual {actual}"
            )
    loaded = load_model_bundle_from_bytes(meta, raw, verify_checksum=verify_checksum)
    return LoadedModel(
        metadata=loaded.metadata,
        bundle=loaded.bundle,
        artifact_sha256=loaded.artifact_sha256,
        artifact_dir=base,
    )


# --------------------------------------------------------------------------------------
# Scoring internals
# --------------------------------------------------------------------------------------


def _build_feature_matrix(bundle: Mapping[str, Any], extracted: features.ExtractedArtifact) -> Any:
    numeric = np.asarray([extracted.feature_vector], dtype=float)
    vectorizer = bundle.get("vectorizer")
    if vectorizer is None:
        return numeric
    text_matrix = vectorizer.transform([extracted.model_text])
    return sparse.hstack([sparse.csr_matrix(numeric), text_matrix], format="csr")


def _raw_probability(bundle: Mapping[str, Any], extracted: features.ExtractedArtifact) -> float:
    matrix = _build_feature_matrix(bundle, extracted)
    estimator = bundle["estimator"]
    proba = estimator.predict_proba(matrix)
    classes = list(estimator.classes_)
    positive_index = classes.index(1)
    probability = float(proba[0, positive_index])
    if not math.isfinite(probability):
        raise ModelError("estimator returned a non-finite probability")
    return min(1.0, max(0.0, probability))


def _is_empty_artifact(artifact: Any) -> bool:
    if isinstance(artifact, str):
        return not artifact.strip()
    if isinstance(artifact, Mapping):
        return all((not isinstance(v, str) or not v.strip()) for v in artifact.values())
    return False


def score_loaded_bundle(
    loaded: LoadedModel,
    artifact: Any,
    *,
    artifact_type: str | None = None,
) -> dict[str, Any]:
    """Score one artifact: numeric + text extraction, calibrated probability and OOD."""
    meta = loaded.metadata
    bundle = loaded.bundle
    expected_type = meta["artifact_type"]
    if artifact_type is not None and features.normalize_artifact_type(artifact_type) != expected_type:
        raise ModelInputError(
            f"artifact_type {artifact_type!r} does not match model artifact_type {expected_type!r}"
        )
    if not isinstance(artifact, (str, Mapping)):
        raise ModelInputError(f"artifact must be a string or mapping, got {type(artifact).__name__}")
    extracted = features.extract(expected_type, artifact)
    probability = _raw_probability(bundle, extracted)
    ood_result = ood.check_ood(
        bundle["ood_state"],
        bundle["ood_models"],
        extracted.feature_vector,
        artifact_type=expected_type,
        language_hint=extracted.language_hint,
    )
    if _is_empty_artifact(artifact):
        if "empty_artifact" not in ood_result["ood_reasons"]:
            ood_result["ood_reasons"] = ["empty_artifact", *ood_result["ood_reasons"]]
        ood_result["ood"] = True
    return {
        "artifact_type": expected_type,
        "probability": probability,
        "ood": bool(ood_result["ood"]),
        "ood_reasons": list(ood_result["ood_reasons"]),
        "ood_details": dict(ood_result["ood_details"]),
        "language_hint": extracted.language_hint,
        "features": extracted.features,
    }


def score_for_evaluation(loaded: LoadedModel, artifact: Any, *, artifact_type: str | None = None) -> dict[str, Any]:
    """Return the calibrated probability **and** OOD flag for evaluation harness use.

    Unlike :func:`predict_from_loaded`, the probability is kept even when OOD so the
    evaluation can publish diagnostic metrics for every row; OOD rows are also reported
    separately and are never flagged positive in abstention-aware metrics. Do not use
    this function to produce end-user detection results.
    """
    scored = score_loaded_bundle(loaded, artifact, artifact_type=artifact_type)
    return {
        "probability": scored["probability"],
        "ood": scored["ood"],
        "ood_reasons": scored["ood_reasons"],
        "ood_details": scored["ood_details"],
        "language_hint": scored["language_hint"],
    }


def model_confidence(
    *,
    probability: float | None,
    threshold: float,
    validation_ece: float | None,
    ood: bool,
) -> tuple[float, dict[str, Any]]:
    """Confidence reflects calibration quality and distance from the threshold.

    ``model_confidence = calibration_quality * (0.5 + 0.5 * relative_threshold_distance)``
    where ``calibration_quality = clamp(1 - validation_ece, 0, 1)`` and
    ``relative_threshold_distance = min(1, |p - threshold| / max(threshold, 1 - threshold))``.
    It is 0.0 when the model abstains (OOD) or when calibration quality is unavailable.
    """
    factors: dict[str, Any] = {
        "formula": "calibration_quality * (0.5 + 0.5 * relative_threshold_distance)",
        "validation_ece": validation_ece,
        "threshold": float(threshold),
        "ood": bool(ood),
    }
    if ood or probability is None:
        factors.update({
            "calibration_quality": None,
            "threshold_distance": None,
            "relative_threshold_distance": None,
            "reason": "abstained_ood" if ood else "no_probability",
        })
        return 0.0, factors
    if validation_ece is None or not math.isfinite(float(validation_ece)):
        factors.update({
            "calibration_quality": 0.0,
            "threshold_distance": round(abs(float(probability) - threshold), 6),
            "relative_threshold_distance": None,
            "reason": "calibration_quality_unavailable",
        })
        return 0.0, factors
    calibration_quality = min(1.0, max(0.0, 1.0 - float(validation_ece)))
    distance = abs(float(probability) - threshold)
    max_distance = max(threshold, 1.0 - threshold, 1e-9)
    relative = min(1.0, distance / max_distance)
    confidence = calibration_quality * (0.5 + 0.5 * relative)
    factors.update({
        "calibration_quality": round(calibration_quality, 6),
        "calibration_quality_source": "1 - validation_ece recorded at training time",
        "threshold_distance": round(distance, 6),
        "relative_threshold_distance": round(relative, 6),
    })
    return round(min(1.0, max(0.0, confidence)), 6), factors


# --------------------------------------------------------------------------------------
# Serving approval + prediction
# --------------------------------------------------------------------------------------


def _serving_gate(metadata: Mapping[str, Any], allow_unapproved: bool) -> tuple[str, list[str]]:
    registry = metadata.get("registry") or {}
    is_active = registry.get("is_active") is True
    approved = registry.get("approved") is True
    approver = registry.get("approver") or registry.get("approved_by")
    deployment_status = metadata.get("deployment_status")
    reasons: list[str] = []
    if not is_active:
        reasons.append("is_active is false")
    if not approved:
        reasons.append("approved is false (no human approver recorded)")
    elif not approver:
        reasons.append("approved is true but no named approver is recorded")
    if deployment_status != "production_ready":
        reasons.append(f"deployment_status is {deployment_status!r}, not 'production_ready'")
    if not reasons:
        return "approved_active", []
    summary = (
        f"model {metadata.get('model_key')}:{metadata.get('model_version')} is not approved for serving "
        f"({'; '.join(reasons)})"
    )
    if not allow_unapproved:
        raise ModelNotApprovedError(summary + "; refusing to predict")
    warnings = [
        summary + "; research-only prediction (serving_mode=research_only_unapproved). "
        "Must not be used for detection decisions or shown as a production ML probability."
    ]
    return "research_only_unapproved", warnings


def predict_from_loaded(
    loaded: LoadedModel,
    artifact: Any,
    *,
    artifact_type: str | None = None,
    allow_unapproved: bool = False,
) -> dict[str, Any]:
    """Predict with a loaded bundle. Strict serving approval unless explicitly overridden."""
    meta = loaded.metadata
    serving_mode, warnings = _serving_gate(meta, allow_unapproved)
    dataset_meta = meta.get("dataset") or {}
    if dataset_meta.get("is_synthetic"):
        warnings.append(
            "Model was trained on SYNTHETIC demo data; predictions are for pipeline testing only "
            "and have no real-world validity."
        )
    scored = score_loaded_bundle(loaded, artifact, artifact_type=artifact_type)
    threshold = float(meta["decision_threshold"])
    ood_flag = bool(scored["ood"])
    probability: float | None = None if ood_flag else float(scored["probability"])
    validation_ece = meta.get("validation_ece")
    confidence, confidence_factors = model_confidence(
        probability=probability,
        threshold=threshold,
        validation_ece=float(validation_ece) if isinstance(validation_ece, (int, float)) and not isinstance(validation_ece, bool) else None,
        ood=ood_flag,
    )
    if ood_flag:
        decision = "abstain"
        abstain = True
    else:
        assert probability is not None
        decision = "phish" if probability >= threshold else "benign"
        abstain = False
    if validation_ece is None:
        warnings.append("validation_ece missing from metadata; model_confidence defaults to 0.0")
    return {
        "category": "ml_classifier",
        "model_key": meta["model_key"],
        "model_version": meta["model_version"],
        "artifact_sha256": loaded.artifact_sha256,
        "feature_schema_version": meta["feature_schema_version"],
        "artifact_type": meta["artifact_type"],
        "probability": probability,
        "ood": ood_flag,
        "ood_reasons": list(scored["ood_reasons"]),
        "abstain": abstain,
        "decision": decision,
        "threshold": threshold,
        "model_confidence": confidence,
        "confidence_factors": confidence_factors,
        "serving_mode": serving_mode,
        "deployment_status": meta.get("deployment_status"),
        "registry": {
            "is_active": bool((meta.get("registry") or {}).get("is_active")),
            "approved": bool((meta.get("registry") or {}).get("approved")),
            "approver": (meta.get("registry") or {}).get("approver"),
        },
        "warnings": warnings,
        "limitations": [
            "ML probability is one evidence category (ml_classifier); it is not an overall risk verdict.",
            "When ood=true the output is abstain and ml_classifier must be treated as missing evidence.",
            "Explanation/model details are available through phishguard_ml.explain, not this result.",
        ],
    }


def predict_artifact(
    artifact_dir: str | Path,
    artifact: Any,
    *,
    artifact_type: str | None = None,
    allow_unapproved: bool = False,
    verify_checksum: bool = True,
) -> dict[str, Any]:
    """Load an artifact directory (verifying checksum) and predict for one artifact."""
    loaded = load_model_bundle(artifact_dir, verify_checksum=verify_checksum)
    return predict_from_loaded(loaded, artifact, artifact_type=artifact_type, allow_unapproved=allow_unapproved)


def predict_from_bytes(
    metadata: Mapping[str, Any],
    artifact_bytes: bytes,
    artifact: Any,
    *,
    artifact_type: str | None = None,
    allow_unapproved: bool = False,
    verify_checksum: bool = True,
) -> dict[str, Any]:
    """Pure function variant for backend callers holding metadata + model bytes.

    ``metadata`` is the parsed ``metadata.json`` document and ``artifact_bytes`` are the
    bytes fetched from the trusted model registry/object store. The SHA-256 is verified
    before deserialisation. No filesystem or network access is performed.
    """
    loaded = load_model_bundle_from_bytes(metadata, artifact_bytes, verify_checksum=verify_checksum)
    return predict_from_loaded(loaded, artifact, artifact_type=artifact_type, allow_unapproved=allow_unapproved)


__all__ = [
    "ArtifactChecksumError",
    "BUNDLE_SCHEMA",
    "FeatureSchemaMismatchError",
    "LoadedModel",
    "METADATA_SCHEMA",
    "ModelError",
    "ModelInputError",
    "ModelLoadError",
    "ModelNotApprovedError",
    "load_model_bundle",
    "load_model_bundle_from_bytes",
    "model_confidence",
    "predict_artifact",
    "predict_from_bytes",
    "predict_from_loaded",
    "score_for_evaluation",
    "score_loaded_bundle",
    "sha256_bytes",
    "sha256_file",
]
