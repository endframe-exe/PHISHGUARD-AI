"""Unit tests for app/services/message_analyzer.py."""

from __future__ import annotations

import re
import socket
from pathlib import Path
from typing import ClassVar

import joblib
import pytest
from amessage_analyzer import (
    analyze_message,
    extract_message_features,
    reset_model_cache,
)
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
REQUIRED_EVIDENCE_KEYS = {"id", "type", "title", "description", "severity", "source"}
REQUIRED_OUTPUT_KEYS = {
    "model_prediction",
    "model_confidence",
    "features",
    "evidence",
    "model_version",
}
REQUIRED_FEATURE_KEYS = {
    "urgency_detected",
    "credential_request_detected",
    "financial_request_detected",
    "suspicious_phrases",
    "embedded_urls",
}


@pytest.fixture(autouse=True)
def _block_network_and_reset_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure zero network/socket activity and reset cached model between tests."""
    reset_model_cache()

    def _forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network/socket access is forbidden in offline message analysis.")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)


@pytest.fixture
def model_artifact(tmp_path: Path) -> Path:
    """Create a lightweight fitted sklearn Pipeline for offline tests."""
    texts = [
        "Hey team, are we still meeting at 3pm for sprint planning?",
        "Thanks for sending over the Q4 notes, looks good.",
        "Urgent: verify your password and OTP immediately at http://example.com/reset",
        "Final notice: overdue invoice requires wire transfer or gift cards today",
    ]
    labels = ["legitimate", "legitimate", "phishing", "phishing"]

    pipeline = Pipeline(
        steps=[
            ("tfidf", TfidfVectorizer()),
            ("clf", DummyClassifier(strategy="prior")),
        ]
    )
    pipeline.fit(texts, labels)

    path = tmp_path / "tfidf_logreg_v1.joblib"
    joblib.dump(pipeline, path)
    return path


def _assert_contract(result: dict[str, object]) -> None:
    assert set(result.keys()) == REQUIRED_OUTPUT_KEYS
    assert result["model_prediction"] in ("phishing", "legitimate")
    assert isinstance(result["model_confidence"], float)
    assert 0.0 <= result["model_confidence"] <= 1.0
    assert result["model_version"] == "tfidf-logreg-v1"

    features = result["features"]
    assert isinstance(features, dict)
    assert set(features.keys()) == REQUIRED_FEATURE_KEYS
    assert isinstance(features["urgency_detected"], bool)
    assert isinstance(features["credential_request_detected"], bool)
    assert isinstance(features["financial_request_detected"], bool)
    assert isinstance(features["suspicious_phrases"], list)
    assert isinstance(features["embedded_urls"], list)

    evidence = result["evidence"]
    assert isinstance(evidence, list)
    for item in evidence:
        assert isinstance(item, dict)
        assert set(item.keys()) == REQUIRED_EVIDENCE_KEYS
        assert isinstance(item["id"], str) and item["id"].startswith("ev_")
        assert isinstance(item["type"], str) and item["type"]
        assert isinstance(item["title"], str) and item["title"]
        assert isinstance(item["description"], str)
        assert "indicator" in item["description"].lower()
        assert not re.search(r"\bmalicious\b", item["description"], flags=re.IGNORECASE)
        assert item["severity"] in VALID_SEVERITIES
        assert isinstance(item["source"], str) and item["source"]


def test_ordinary_legitimate_message(model_artifact: Path) -> None:
    result = analyze_message(
        "Hi Alex, could you share the slides from yesterday's architecture review?",
        artifact_path=model_artifact,
    )
    _assert_contract(result)
    assert result["features"]["urgency_detected"] is False
    assert result["features"]["credential_request_detected"] is False
    assert result["features"]["financial_request_detected"] is False
    assert result["features"]["embedded_urls"] == []
    assert result["evidence"] == []


def test_urgency_detection(model_artifact: Path) -> None:
    result = analyze_message(
        "Your account status must be reviewed immediately before it expires today.",
        artifact_path=model_artifact,
    )
    _assert_contract(result)
    assert result["features"]["urgency_detected"] is True
    urgency_items = [e for e in result["evidence"] if e["type"] == "urgency_language"]
    assert len(urgency_items) == 1
    assert urgency_items[0]["severity"] == "medium"


def test_credential_request_detection(model_artifact: Path) -> None:
    result = analyze_message(
        "Please enter your OTP and confirm your password to keep access active.",
        artifact_path=model_artifact,
    )
    _assert_contract(result)
    assert result["features"]["credential_request_detected"] is True
    cred_items = [e for e in result["evidence"] if e["type"] == "credential_request"]
    assert len(cred_items) == 1
    assert cred_items[0]["severity"] == "high"


def test_financial_request_detection(model_artifact: Path) -> None:
    result = analyze_message(
        "Overdue invoice attached; please complete a wire transfer or send gift cards.",
        artifact_path=model_artifact,
    )
    _assert_contract(result)
    assert result["features"]["financial_request_detected"] is True
    fin_items = [e for e in result["evidence"] if e["type"] == "financial_request"]
    assert len(fin_items) == 1
    assert fin_items[0]["severity"] == "medium"


def test_multiple_urls_deduped_and_stripped(model_artifact: Path) -> None:
    msg = (
        "Check https://example.com/a, then visit https://example.com/a, "
        "or www.example.org/b). Also malformed http://."
    )
    result = analyze_message(msg, artifact_path=model_artifact)
    _assert_contract(result)
    assert result["features"]["embedded_urls"] == [
        "https://example.com/a",
        "www.example.org/b",
    ]
    url_items = [e for e in result["evidence"] if e["type"] == "embedded_urls"]
    assert len(url_items) == 1
    assert url_items[0]["severity"] == "low"


def test_no_url_message(model_artifact: Path) -> None:
    result = analyze_message("Let's grab coffee after standup.", artifact_path=model_artifact)
    _assert_contract(result)
    assert result["features"]["embedded_urls"] == []
    assert all(e["type"] != "embedded_urls" for e in result["evidence"])


@pytest.mark.parametrize("bad_input", [None, "", "   ", 12345, ["list"], {"k": "v"}])
def test_empty_none_and_non_string_inputs(bad_input: object, model_artifact: Path) -> None:
    result = analyze_message(bad_input, artifact_path=model_artifact)
    _assert_contract(result)
    assert result["features"] == {
        "urgency_detected": False,
        "credential_request_detected": False,
        "financial_request_detected": False,
        "suspicious_phrases": [],
        "embedded_urls": [],
    }
    assert result["evidence"] == []


def test_rule_features_do_not_dictate_model_prediction(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Model output and rule features stay independent."""
    class _AlwaysLegitModel:
        classes_: ClassVar[list[str]] = ["legitimate", "phishing"]

        def predict_proba(self, texts: list[str]) -> list[list[float]]:
            return [[0.92, 0.08] for _ in texts]

    artifact = tmp_path / "indep.joblib"
    joblib.dump(_AlwaysLegitModel(), artifact)

    res = analyze_message(
        "Urgent: enter your password and send a wire transfer immediately!",
        artifact_path=artifact,
    )
    _assert_contract(res)
    assert res["features"]["urgency_detected"] is True
    assert res["features"]["credential_request_detected"] is True
    assert res["features"]["financial_request_detected"] is True
    assert res["model_prediction"] == "legitimate"
    assert res["model_confidence"] == pytest.approx(0.92)


def test_missing_artifact_raises_clear_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.joblib"
    with pytest.raises(FileNotFoundError, match="Message model artifact not found"):
        analyze_message("hello", artifact_path=missing)


def test_extract_features_pure_function() -> None:
    feats = extract_message_features("Account suspended: verify your identity now.")
    assert feats.urgency_detected is True
    assert "account suspended" in [p.lower() for p in feats.suspicious_phrases]
    assert "verify your identity" in [p.lower() for p in feats.suspicious_phrases]