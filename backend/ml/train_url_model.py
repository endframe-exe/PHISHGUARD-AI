"""Offline trainer comparing Logistic Regression vs Random Forest (and XGBoost if installed) on static URL features.

Loads domain-aware cleaned splits (`url_train.parquet`, `url_val.parquet`, `url_test.parquet`),
extracts strictly offline lexical/structural/brand features via `ml.url_features`,
compares candidate models on the validation set ONLY, evaluates the selected winner
once on the held-out test set, saves the artifact via joblib, writes an evaluation
report JSON, and logs metrics into `model_metadata`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.base import get_engine
from app.db.models import ModelMetadata
from ml.evaluation import compute_classification_metrics
from ml.url_features import URL_FEATURE_NAMES, extract_url_feature_vector

logger = logging.getLogger(__name__)

BACKEND_ROOT = Path(__file__).resolve().parents[1]
PROCESSED_DATA_DIR = BACKEND_ROOT / "data" / "processed"
DEFAULT_ARTIFACT_PATH = BACKEND_ROOT / "models" / "artifacts" / "url_classifier_v2.joblib"
DEFAULT_REPORT_PATH = BACKEND_ROOT / "models" / "reports" / "url_eval_report.json"

MODEL_NAME = "url_static_classifier"
MODEL_VERSION = "url-classifier-v2"
URL_LABELS = ["legitimate", "phishing"]


@dataclass(frozen=True)
class UrlTrainingResult:
    """Summary of URL model training, validation selection, and test evaluation."""

    model_name: str
    model_version: str
    selected_algorithm: str
    artifact_path: str
    artifact_hash: str
    training_samples: int
    validation_samples: int
    test_samples: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    confusion_matrix: list[list[int]]
    validation_comparison: dict[str, dict[str, Any]]
    test_metrics: dict[str, Any]
    logged_to_db: bool

    @property
    def comparison(self) -> dict[str, dict[str, Any]]:
        """Backward-compatible alias for validation_comparison."""
        return self.validation_comparison


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_splits(
    processed_dir: Path,
    corpus: tuple[tuple[str, str], ...] | None,
    random_state: int,
) -> tuple[list[str], list[str], list[str], list[str], list[str], list[str], str]:
    """Load processed parquet splits, or split an explicit corpus for unit tests."""
    train_p = processed_dir / "url_train.parquet"
    val_p = processed_dir / "url_val.parquet"
    test_p = processed_dir / "url_test.parquet"

    if corpus is None and train_p.exists() and val_p.exists() and test_p.exists():
        tr = pd.read_parquet(train_p)
        va = pd.read_parquet(val_p)
        te = pd.read_parquet(test_p)
        return (
            tr["url"].astype(str).tolist(),
            tr["label"].astype(str).tolist(),
            va["url"].astype(str).tolist(),
            va["label"].astype(str).tolist(),
            te["url"].astype(str).tolist(),
            te["label"].astype(str).tolist(),
            "processed_parquet",
        )

    if corpus is None:
        raise FileNotFoundError(
            f"Processed URL splits not found in {processed_dir}. Run `python -m ml.clean_and_split` first."
        )

    urls = [u for u, _ in corpus]
    labels = [lbl for _, lbl in corpus]
    u_tr_va, u_te, y_tr_va, y_te = train_test_split(
        urls, labels, test_size=0.2, stratify=labels, random_state=random_state
    )
    u_tr, u_va, y_tr, y_va = train_test_split(
        u_tr_va, y_tr_va, test_size=0.25, stratify=y_tr_va, random_state=random_state
    )
    return u_tr, y_tr, u_va, y_va, u_te, y_te, "custom_corpus"


def log_url_model_metadata(result: UrlTrainingResult, session: Session | None = None) -> bool:
    """Persist URL model metrics to `model_metadata` table."""
    owns_session = session is None
    if session is None:
        try:
            session = Session(bind=get_engine())
        except SQLAlchemyError as exc:
            logger.warning("Skipping url model_metadata DB log (%s).", type(exc).__name__)
            return False

    try:
        existing_active = session.scalars(
            select(ModelMetadata).where(
                ModelMetadata.model_name == result.model_name,
                ModelMetadata.is_active.is_(True),
            )
        ).all()
        for row in existing_active:
            if row.model_version != result.model_version:
                row.is_active = False

        existing = session.scalar(
            select(ModelMetadata).where(
                ModelMetadata.model_name == result.model_name,
                ModelMetadata.model_version == result.model_version,
            )
        )
        notes_payload = json.dumps(
            {
                "selected_algorithm": result.selected_algorithm,
                "false_positive_rate": result.false_positive_rate,
                "confusion_matrix": result.confusion_matrix,
                "validation_comparison": result.validation_comparison,
                "test_metrics": result.test_metrics,
                "feature_count": len(URL_FEATURE_NAMES),
            }
        )
        if existing is None:
            session.add(
                ModelMetadata(
                    model_name=result.model_name,
                    model_version=result.model_version,
                    artifact_path=result.artifact_path,
                    artifact_hash=result.artifact_hash,
                    framework="scikit-learn",
                    accuracy=result.accuracy,
                    precision_score=result.precision,
                    recall_score=result.recall,
                    f1_score=result.f1,
                    training_samples=result.training_samples,
                    is_active=True,
                    promoted_at=datetime.now(UTC),
                    notes=notes_payload,
                )
            )
        else:
            existing.artifact_path = result.artifact_path
            existing.artifact_hash = result.artifact_hash
            existing.accuracy = result.accuracy
            existing.precision_score = result.precision
            existing.recall_score = result.recall
            existing.f1_score = result.f1
            existing.training_samples = result.training_samples
            existing.is_active = True
            existing.promoted_at = datetime.now(UTC)
            existing.notes = notes_payload

        session.commit()
        return True
    except SQLAlchemyError as exc:
        session.rollback()
        logger.warning("Skipping url model_metadata DB log (%s).", type(exc).__name__)
        return False
    finally:
        if owns_session:
            session.close()


def train_url_model(
    *,
    corpus: tuple[tuple[str, str], ...] | None = None,
    processed_dir: Path = PROCESSED_DATA_DIR,
    artifact_path: Path | str = DEFAULT_ARTIFACT_PATH,
    report_path: Path | str | None = DEFAULT_REPORT_PATH,
    random_state: int = 42,
    session: Session | None = None,
    log_to_db: bool = True,
) -> UrlTrainingResult:
    """Train Logistic Regression & Random Forest (plus XGBoost if installed), select on val, evaluate on test."""
    u_tr, y_tr, u_va, y_va, u_te, y_te, data_source = _load_splits(
        processed_dir, corpus, random_state
    )

    X_train = [extract_url_feature_vector(u) for u in u_tr]
    X_val = [extract_url_feature_vector(u) for u in u_va]
    X_test = [extract_url_feature_vector(u) for u in u_te]

    candidates: dict[str, Any] = {
        "logistic_regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=250,
            max_depth=24,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        ),
    }

    try:
        from xgboost import XGBClassifier  # type: ignore[import-not-found]

        candidates["xgboost"] = XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            random_state=random_state,
            eval_metric="logloss",
        )
    except ImportError:
        pass

    val_comparison: dict[str, dict[str, Any]] = {}
    fitted_models: dict[str, Any] = {}
    for name, estimator in candidates.items():
        if name == "xgboost":
            y_tr_bin = [1 if y == "phishing" else 0 for y in y_tr]
            estimator.fit(X_train, y_tr_bin)
            raw_pred = estimator.predict(X_val)
            y_val_pred = ["phishing" if int(p) == 1 else "legitimate" for p in raw_pred]
        else:
            estimator.fit(X_train, y_tr)
            y_val_pred = estimator.predict(X_val).tolist()

        fitted_models[name] = estimator
        val_comparison[name] = compute_classification_metrics(
            y_va, y_val_pred, labels=URL_LABELS, positive_label="phishing"
        )

    best_name = max(
        val_comparison.keys(),
        key=lambda k: (
            val_comparison[k]["f1"],
            -val_comparison[k]["false_positive_rate"],
            val_comparison[k]["accuracy"],
        ),
    )
    best_model = fitted_models[best_name]

    # Single held-out test evaluation (never used for selection or tuning)
    if best_name == "xgboost":
        raw_test_pred = best_model.predict(X_test)
        y_test_pred = ["phishing" if int(p) == 1 else "legitimate" for p in raw_test_pred]
    else:
        y_test_pred = best_model.predict(X_test).tolist()

    test_metrics = compute_classification_metrics(
        y_te, y_test_pred, labels=URL_LABELS, positive_label="phishing"
    )

    out_path = Path(artifact_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": best_model,
            "model_name": MODEL_NAME,
            "model_version": MODEL_VERSION,
            "selected_algorithm": best_name,
            "feature_names": URL_FEATURE_NAMES,
            "labels": URL_LABELS,
            "data_source": data_source,
            "validation_comparison": val_comparison,
            "test_metrics": test_metrics,
            "trained_at": datetime.now(UTC).isoformat(),
        },
        out_path,
    )
    artifact_hash = _sha256_file(out_path)

    if report_path is not None:
        r_path = Path(report_path)
        r_path.parent.mkdir(parents=True, exist_ok=True)
        r_path.write_text(
            json.dumps(
                {
                    "generated_at": datetime.now(UTC).isoformat(),
                    "model_name": MODEL_NAME,
                    "model_version": MODEL_VERSION,
                    "data_source": data_source,
                    "selection_criterion": "validation_f1 (tie-break: lowest validation_fpr, highest validation_accuracy)",
                    "selected_algorithm": best_name,
                    "split_sizes": {
                        "train": len(X_train),
                        "val": len(X_val),
                        "test": len(X_test),
                    },
                    "feature_names": list(URL_FEATURE_NAMES),
                    "validation_comparison": val_comparison,
                    "test_evaluation": test_metrics,
                    "artifact_path": str(out_path),
                    "artifact_hash": artifact_hash,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    result = UrlTrainingResult(
        model_name=MODEL_NAME,
        model_version=MODEL_VERSION,
        selected_algorithm=best_name,
        artifact_path=str(out_path),
        artifact_hash=artifact_hash,
        training_samples=len(X_train),
        validation_samples=len(X_val),
        test_samples=len(X_test),
        accuracy=test_metrics["accuracy"],
        precision=test_metrics["precision"],
        recall=test_metrics["recall"],
        f1=test_metrics["f1"],
        false_positive_rate=test_metrics["false_positive_rate"],
        confusion_matrix=test_metrics["confusion_matrix"],
        validation_comparison=val_comparison,
        test_metrics=test_metrics,
        logged_to_db=False,
    )

    logged = log_url_model_metadata(result, session=session) if log_to_db else False
    return UrlTrainingResult(**{**asdict(result), "logged_to_db": logged})


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate PhishGuard URL classifier.")
    parser.add_argument("--processed-dir", type=Path, default=PROCESSED_DATA_DIR)
    parser.add_argument("--artifact-path", type=Path, default=DEFAULT_ARTIFACT_PATH)
    parser.add_argument("--report-path", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-db", action="store_true")
    args = parser.parse_args()

    res = train_url_model(
        processed_dir=args.processed_dir,
        artifact_path=args.artifact_path,
        report_path=args.report_path,
        random_state=args.seed,
        log_to_db=not args.no_db,
    )
    print(json.dumps(asdict(res), indent=2))


if __name__ == "__main__":
    main()
