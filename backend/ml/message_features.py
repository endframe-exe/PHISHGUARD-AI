"""Explainable domain-specific feature extractor for message classification.

Reuses `app.services.message_analyzer.extract_message_features` and adds
explicit non-negative indicators for OTP requests and account threats so the
transformer is compatible with both LogisticRegression and ComplementNB.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin

from app.services.message_analyzer import extract_message_features

_OTP_RE = re.compile(
    r"\b(?:otp|one[- ]time password|verification code|security code|2fa|mfa|pin|cvv)\b",
    re.IGNORECASE,
)
_ACCOUNT_THREAT_RE = re.compile(
    r"\b(?:suspend(?:ed)?|block(?:ed)?|lock(?:ed)?|restrict(?:ed)?|terminat(?:e|ed)|"
    r"deactivat(?:e|ed)|frozen|unauthorized|compromised|kyc (?:expired|pending)|legal action)\b",
    re.IGNORECASE,
)

EXPLAINABLE_FEATURE_NAMES: tuple[str, ...] = (
    "urgency_detected",
    "credential_request_detected",
    "otp_request_detected",
    "account_threat_detected",
    "financial_manipulation_detected",
    "has_embedded_url",
    "embedded_url_count",
)


def extract_explainable_row(text: str) -> list[float]:
    """Extract non-negative explainable features for a single message string."""
    raw = str(text or "")
    feats = extract_message_features(raw)
    otp_hit = bool(_OTP_RE.search(raw))
    threat_hit = bool(_ACCOUNT_THREAT_RE.search(raw))
    return [
        float(feats.urgency_detected),
        float(feats.credential_request_detected),
        float(otp_hit),
        float(threat_hit),
        float(feats.financial_request_detected),
        float(bool(feats.embedded_urls)),
        float(len(feats.embedded_urls)),
    ]


class MessageExplainableFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer returning sparse non-negative explainable features."""

    def fit(self, X: Iterable[str], y: object = None) -> MessageExplainableFeatureExtractor:
        return self

    def transform(self, X: Iterable[str]) -> csr_matrix:
        rows = [extract_explainable_row(text) for text in X]
        return csr_matrix(np.asarray(rows, dtype=np.float64))

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.asarray(EXPLAINABLE_FEATURE_NAMES, dtype=object)
