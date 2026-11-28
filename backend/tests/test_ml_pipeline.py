"""Comprehensive tests for dataset ingestion, cleaning, domain-aware splitting, ML scoring, and fallbacks."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from app.schemas.threat import EvidenceItem
from app.services.message_analyzer import analyze_message, reset_model_cache
from app.services.risk_engine import MAX_ML_ONLY_RISK_SCORE, compute_risk_assessment
from app.services.url_ml_scorer import (
    DEFAULT_URL_MODEL_PATH,
    reset_url_model_cache,
    score_url_ml,
    to_url_ml_evidence,
)
from ml.clean_and_split import (
    clean_message_dataframe,
    clean_url_dataframe,
    split_messages_stratified,
    split_urls_domain_aware,
    verify_message_no_leakage,
    verify_url_no_leakage,
)
from ml.ingest_datasets import RAW_DATA_DIR, ingest_datasets
from ml.message_features import (
    EXPLAINABLE_FEATURE_NAMES,
    MessageExplainableFeatureExtractor,
)
from ml.train_message_model import HYBRID_ARTIFACT_PATH
from ml.url_features import URL_FEATURE_NAMES, extract_url_feature_vector


def test_ingest_datasets_manifest(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest = ingest_datasets(raw_dir=RAW_DATA_DIR, manifest_path=manifest_path)
    assert manifest_path.is_file()
    assert manifest["summary"]["total_url_raw_records"] == 11430
    assert manifest["summary"]["total_message_raw_records"] == 5971
    assert len(manifest["datasets"]) == 3


def test_clean_url_dataframe_and_domain_aware_split() -> None:
    raw = pd.DataFrame(
        {
            "url": [
                "HTTPS://Example.COM/login",
                "https://example.com/login",  # duplicate after normalization
                "https://sub.example.com/reset",  # same registered domain
                "https://bank-verify.xyz/auth",
                "https://sub.bank-verify.xyz/otp",
                "https://docs.python.org/3/",
                "https://github.com/python/cpython",
                "https://wikipedia.org/wiki/Security",
                "https://conflict.test/a",
                "https://conflict.test/a",
                None,
            ],
            "status": [
                "legitimate",
                "legitimate",
                "legitimate",
                "phishing",
                "phishing",
                "legitimate",
                "legitimate",
                "legitimate",
                "legitimate",
                "phishing",  # conflicting label -> dropped
                "phishing",
            ],
        }
    )
    cleaned, stats = clean_url_dataframe(raw)
    assert stats["duplicates_removed"] == 1
    assert stats["conflicting_label_urls_removed"] == 1
    assert "https://conflict.test/a" not in set(cleaned["url"])

    train_df, val_df, test_df, split_stats = split_urls_domain_aware(
        cleaned, random_state=42, test_size=0.25, val_size=0.25
    )
    leakage = verify_url_no_leakage(train_df, val_df, test_df)
    assert all(v == 0 for v in leakage.values())
    assert split_stats["leakage_checks"] == leakage


def test_clean_message_dataframe_and_stratified_split() -> None:
    rows = [
        ("ham", "Meeting at 3pm in room B"),
        ("ham", "  meeting   at 3pm in room B  "),  # case/whitespace dup
        ("Spam", "Win a FREE voucher now! Reply YES"),
        ("Smishing", "URGENT: Your bank OTP is required at http://bad.xyz"),
        ("ham", "Conflict text"),
        ("smishing", "Conflict text"),  # conflicting label -> dropped
    ]
    for i in range(12):
        rows.append(("ham", f"Regular lunch message {i}"))
        rows.append(("spam", f"Promo deal offer {i}"))
        rows.append(("smishing", f"Verify your bank PIN immediately {i} http://phish{i}.xyz"))

    raw = pd.DataFrame(rows, columns=["LABEL", "TEXT"])
    cleaned, stats = clean_message_dataframe(raw)
    assert stats["conflicting_label_texts_removed"] == 1
    assert stats["duplicates_removed"] == 1
    assert set(cleaned["label"].unique()) == {"ham", "spam", "phishing"}

    train_df, val_df, test_df, _ = split_messages_stratified(cleaned, random_state=42)
    leakage = verify_message_no_leakage(train_df, val_df, test_df)
    assert all(v == 0 for v in leakage.values())


def test_feature_extractors_shapes() -> None:
    vec = extract_url_feature_vector("http://paypal-login-verify.xyz/auth?next=http://evil.tk")
    assert len(vec) == len(URL_FEATURE_NAMES)
    assert all(isinstance(v, float) for v in vec)

    extractor = MessageExplainableFeatureExtractor()
    mat = extractor.transform(
        [
            "URGENT: Verify OTP and password immediately! Send money via http://evil.xyz",
            "See you at lunch tomorrow.",
        ]
    )
    assert mat.shape == (2, len(EXPLAINABLE_FEATURE_NAMES))
    assert (mat.toarray() >= 0).all()


def test_url_ml_scorer_trained_and_missing_fallback(tmp_path: Path) -> None:
    reset_url_model_cache()
    assert DEFAULT_URL_MODEL_PATH.is_file()

    pred = score_url_ml("http://192.168.1.55/sbi-kyc-login.php?verify=otp")
    assert pred.available is True
    assert pred.model_version == "url-classifier-v2"
    assert pred.phishing_probability is not None
    assert 0.0 <= pred.phishing_probability <= 1.0

    missing = score_url_ml(
        "https://example.com", artifact_path=tmp_path / "does_not_exist.joblib"
    )
    assert missing.available is False
    assert missing.phishing_probability is None
    assert missing.error is not None
    assert to_url_ml_evidence(missing) == []


def test_message_analyzer_trained_and_missing_fallback(tmp_path: Path) -> None:
    reset_model_cache()
    assert HYBRID_ARTIFACT_PATH.is_file()

    res = analyze_message(
        "URGENT: Your bank account is suspended. Verify OTP at http://sbi-kyc.xyz/login",
        artifact_path=HYBRID_ARTIFACT_PATH,
    )
    assert res["model_available"] is True
    assert res["model_prediction"] == "phishing"
    assert res["phishing_probability"] is not None
    assert res["phishing_probability"] > 0.5

    missing = analyze_message(
        "URGENT: Verify your password immediately at http://evil.xyz",
        artifact_path=tmp_path / "missing_model.joblib",
    )
    assert missing["model_available"] is False
    assert missing["model_prediction"] == "inconclusive"
    assert missing["phishing_probability"] is None
    assert len(missing["evidence"]) >= 1


def test_ml_probability_kept_separate_from_risk_and_confidence() -> None:
    ml_only_ev = [
        EvidenceItem(
            id="ev_ml_only",
            source="url",
            category="url_ml_classifier",
            detail="ML classifier flagged URL at 0.99 probability.",
            weight=0.95,  # intentionally huge to test risk_engine cap
            indicator_only=True,
        )
    ]
    assessment = compute_risk_assessment(
        ml_only_ev,
        checked_channels=["url"],
        skipped_channels=[],
        external_reputation_status="not_checked",
    )
    assert assessment.risk_score <= MAX_ML_ONLY_RISK_SCORE
    assert assessment.confidence_score < 0.7
