"""Unit tests for ml/train_message_model.py and app/services/message_analyzer.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import ModelMetadata
from app.services.message_analyzer import (
    MAX_TXT_FILE_BYTES,
    MessageFileValidationError,
    analyze_message,
    analyze_message_file,
    reset_model_cache,
    to_threat_evidence_items,
    validate_and_read_txt_bytes,
)
from ml.train_message_model import MODEL_NAME, MODEL_VERSION, train_message_model


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    reset_model_cache()


def test_train_message_model_logs_metrics_to_model_metadata(tmp_path: Path) -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    artifact_path = tmp_path / "tfidf_logreg_v1.joblib"

    with Session(engine) as session:
        result = train_message_model(artifact_path=artifact_path, session=session)
        assert artifact_path.is_file()
        assert result.logged_to_db is True
        assert result.training_samples + result.test_samples == 60
        assert 0.0 <= result.precision <= 1.0
        assert 0.0 <= result.recall <= 1.0
        assert 0.0 <= result.f1 <= 1.0
        assert 0.0 <= result.false_positive_rate <= 1.0
        assert len(result.confusion_matrix) == 2

        row = session.scalar(
            select(ModelMetadata).where(
                ModelMetadata.model_name == MODEL_NAME,
                ModelMetadata.model_version == MODEL_VERSION,
            )
        )
        assert row is not None
        assert row.precision_score == pytest.approx(result.precision)
        assert row.recall_score == pytest.approx(result.recall)
        assert row.f1_score == pytest.approx(result.f1)
        notes = json.loads(row.notes or "{}")
        assert "confusion_matrix" in notes
        assert "false_positive_rate" in notes


def test_analyze_message_extracts_urls_and_structured_evidence(tmp_path: Path) -> None:
    artifact_path = tmp_path / "model.joblib"
    train_message_model(artifact_path=artifact_path, log_to_db=False)

    phishing_msg = (
        "URGENT: Your account is suspended. Enter your OTP and password immediately "
        "or send a wire transfer via https://evil-login-check.xyz/verify and www.bad-pay.tk."
    )
    res = analyze_message(phishing_msg, artifact_path=artifact_path)
    assert res["model_prediction"] == "phishing"
    assert res["features"]["urgency_detected"] is True
    assert res["features"]["credential_request_detected"] is True
    assert res["features"]["financial_request_detected"] is True
    assert res["features"]["embedded_urls"] == [
        "https://evil-login-check.xyz/verify",
        "www.bad-pay.tk",
    ]

    ev_items = to_threat_evidence_items(res["evidence"])
    categories = {ev.category for ev in ev_items}
    assert {"urgency_language", "credential_request", "financial_request", "embedded_urls"}.issubset(
        categories
    )
    assert all(ev.source == "message" and ev.indicator_only is True for ev in ev_items)


def test_analyze_message_legitimate_text(tmp_path: Path) -> None:
    artifact_path = tmp_path / "model.joblib"
    train_message_model(artifact_path=artifact_path, log_to_db=False)

    res = analyze_message(
        "Hi team, please find attached the meeting notes from yesterday's retrospective.",
        artifact_path=artifact_path,
    )
    assert res["model_prediction"] == "legitimate"
    assert res["evidence"] == []


def test_txt_file_input_valid_and_rejections(tmp_path: Path) -> None:
    artifact_path = tmp_path / "model.joblib"
    train_message_model(artifact_path=artifact_path, log_to_db=False)

    valid_txt = tmp_path / "sample.txt"
    valid_txt.write_text(
        "Urgent: verify your password immediately at https://phish.xyz/login",
        encoding="utf-8",
    )
    res = analyze_message_file(valid_txt, artifact_path=artifact_path)
    assert res["features"]["urgency_detected"] is True
    assert res["features"]["credential_request_detected"] is True

    # Reject .eml and .pdf extensions
    eml_file = tmp_path / "mail.eml"
    eml_file.write_text("From: a@b.com\nSubject: test\n\nhello", encoding="utf-8")
    with pytest.raises(MessageFileValidationError):
        analyze_message_file(eml_file, artifact_path=artifact_path)

    pdf_file = tmp_path / "doc.pdf"
    pdf_file.write_bytes(b"%PDF-1.4 fake pdf")
    with pytest.raises(MessageFileValidationError):
        analyze_message_file(pdf_file, artifact_path=artifact_path)

    # Reject disguised PDF bytes inside .txt
    disguised_pdf = tmp_path / "disguised.txt"
    disguised_pdf.write_bytes(b"%PDF-1.7\n...")
    with pytest.raises(MessageFileValidationError):
        analyze_message_file(disguised_pdf, artifact_path=artifact_path)

    # Reject binary null bytes and > 1 MB
    with pytest.raises(MessageFileValidationError):
        validate_and_read_txt_bytes(b"hello\x00world", filename="bad.txt")

    with pytest.raises(MessageFileValidationError):
        validate_and_read_txt_bytes(b"a" * (MAX_TXT_FILE_BYTES + 1), filename="big.txt")
