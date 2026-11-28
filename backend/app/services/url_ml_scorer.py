"""Offline URL ML prediction service with versioning and missing-model fallback.

Loads the joblib-serialized URL classifier artifact produced by
`ml/train_url_model.py`, computes phishing probability from strictly static
URL features (`ml.url_features.extract_url_feature_vector`), and emits a
bounded supporting `EvidenceItem` for `risk_engine.py`.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from app.schemas.threat import EvidenceItem
from ml.url_features import extract_url_feature_vector

logger = logging.getLogger(__name__)

BACKEND_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_URL_MODEL_PATH = BACKEND_ROOT / "models" / "artifacts" / "url_classifier_v2.joblib"

_MODEL_CACHE: dict[Path, dict[str, Any]] = {}


@dataclass(frozen=True)
class UrlMlPrediction:
    """Structured ML prediction result for a URL (separate from final risk score)."""

    available: bool
    model_name: str | None
    model_version: str | None
    selected_algorithm: str | None
    prediction: str | None
    phishing_probability: float | None
    error: str | None = None


def reset_url_model_cache() -> None:
    """Clear the cached URL ML artifact (used in tests)."""
    _MODEL_CACHE.clear()


def _load_url_artifact(path: Path) -> dict[str, Any]:
    resolved = path.resolve()
    if resolved not in _MODEL_CACHE:
        payload = joblib.load(resolved)
        if not isinstance(payload, dict) or "pipeline" not in payload:
            raise ValueError("Invalid URL model artifact structure.")
        _MODEL_CACHE[resolved] = payload
    return _MODEL_CACHE[resolved]


def score_url_ml(
    url: str,
    *,
    artifact_path: Path | str | None = None,
) -> UrlMlPrediction:
    """Score a URL using the versioned static ML artifact with missing-model fallback."""
    target = Path(artifact_path) if artifact_path is not None else DEFAULT_URL_MODEL_PATH
    if not target.is_file():
        return UrlMlPrediction(
            available=False,
            model_name=None,
            model_version=None,
            selected_algorithm=None,
            prediction=None,
            phishing_probability=None,
            error=f"URL model artifact not found at {target.name}",
        )

    try:
        artifact = _load_url_artifact(target)
        pipeline = artifact["pipeline"]
        model_name = str(artifact.get("model_name", "url_static_classifier"))
        model_version = str(artifact.get("model_version", "unknown"))
        algorithm = str(artifact.get("selected_algorithm", "unknown"))
        labels = list(artifact.get("labels") or ["legitimate", "phishing"])

        vec = [extract_url_feature_vector(url)]
        if hasattr(pipeline, "predict_proba"):
            probs = pipeline.predict_proba(vec)[0]
            if hasattr(pipeline, "classes_"):
                classes = [str(c) for c in pipeline.classes_]
            else:
                classes = labels
            if "phishing" in classes:
                phish_idx = classes.index("phishing")
            elif "1" in classes:
                phish_idx = classes.index("1")
            else:
                phish_idx = len(probs) - 1
            phish_prob = float(probs[phish_idx])
        else:
            raw_pred = str(pipeline.predict(vec)[0])
            phish_prob = 1.0 if raw_pred in {"phishing", "1"} else 0.0

        prediction = "phishing" if phish_prob >= 0.5 else "legitimate"
        return UrlMlPrediction(
            available=True,
            model_name=model_name,
            model_version=model_version,
            selected_algorithm=algorithm,
            prediction=prediction,
            phishing_probability=round(phish_prob, 4),
            error=None,
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        logger.warning("URL ML scoring fallback triggered (%s).", type(exc).__name__)
        return UrlMlPrediction(
            available=False,
            model_name=None,
            model_version=None,
            selected_algorithm=None,
            prediction=None,
            phishing_probability=None,
            error=f"Failed to load/run URL model: {type(exc).__name__}",
        )


def to_url_ml_evidence(pred: UrlMlPrediction) -> list[EvidenceItem]:
    """Convert a high-probability URL ML prediction into a bounded supporting EvidenceItem."""
    if (
        not pred.available
        or pred.phishing_probability is None
        or pred.phishing_probability < 0.65
    ):
        return []

    prob = float(pred.phishing_probability)
    weight = round(min(0.45, 0.20 + (prob - 0.5) * 0.5), 4)
    return [
        EvidenceItem(
            id=f"ev_{uuid.uuid4().hex[:12]}",
            source="url",
            category="url_ml_classifier",
            detail=(
                f"Offline static URL ML classifier ({pred.model_version}, {pred.selected_algorithm}) "
                f"scored URL phishing probability at {prob:.2f} (supporting indicator only)."
            ),
            weight=weight,
            indicator_only=True,
        )
    ]
