"""Offline message feature extraction and TF-IDF + LogisticRegression inference.

This module performs purely local rule/regex feature extraction and scikit-learn
pipeline inference. It never resolves DNS, opens sockets, fetches URLs, or
computes risk scores or final phishing verdicts.
"""

from __future__ import annotations

import os
import re
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import joblib

from app.schemas.threat import EvidenceItem as ThreatEvidenceItem

ANALYZER_SOURCE = "message_static_analyzer"
MODEL_VERSION = "message-hybrid-v2"
DEFAULT_MODEL_ARTIFACT_PATH = Path("models/artifacts/message_classifier_v2.joblib")
LEGACY_MODEL_ARTIFACT_PATH = Path("models/artifacts/tfidf_logreg_v1.joblib")
DEFAULT_EVAL_ARTIFACT_PATH = Path("models/artifacts/tfidf_logreg_v1_eval_split.joblib")
MAX_TXT_FILE_BYTES = 1 * 1024 * 1024  # 1 MB
REJECTED_FILE_EXTENSIONS = frozenset({".eml", ".pdf", ".msg", ".docx", ".doc", ".exe", ".zip"})


class MessageFileValidationError(ValueError):
    """Raised when an uploaded/submitted message file violates .txt constraints."""

SeverityLevel = Literal["low", "medium", "high", "critical"]
ModelLabel = Literal["phishing", "legitimate"]

# Matches explicit http(s):// URLs or www. hosts while stopping before whitespace/delimiters.
_URL_CANDIDATE_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'`\)\]\}]+"
)

# Trailing punctuation often attached to URLs in prose or SMS/email bodies.
_TRAILING_PUNCTUATION_RE = re.compile(r"[.,;:!?\"'\]\)\}>]+$")

# Urgency indicators: time pressure or immediate action demands.
URGENCY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:act|respond|reply|confirm|verify|update|pay|click)\b(?:\s+\w+){0,4}\s+now\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+\d+\s+(?:hours?|hrs?|minutes?|mins?|days?)\b", re.IGNORECASE),
    re.compile(r"\b(?:final\s+notice|last\s+warning|final\s+warning|urgent\s+action)\b", re.IGNORECASE),
    re.compile(r"\b(?:expires?|expiring)\s+(?:today|tonight|soon|shortly)\b", re.IGNORECASE),
    re.compile(r"\bimmediately\b", re.IGNORECASE),
)

# Credential request indicators: explicit requests for secrets, codes, or login verification.
CREDENTIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:enter|provide|confirm|reset|verify)\s+(?:your\s+)?(?:password|passcode|pin|otp)\b", re.IGNORECASE),
    re.compile(r"\b(?:one-time\s+password|verification\s+code|security\s+code|2fa\s+code|mfa\s+code)\b", re.IGNORECASE),
    re.compile(r"\b(?:login\s+credentials?|account\s+password|social\s+security\s+number|\bssn\b)\b", re.IGNORECASE),
)

# Financial request indicators: transfers, gift cards, invoices, or payment demands.
FINANCIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:wire\s+transfer|bank\s+transfer|ach\s+transfer)\b", re.IGNORECASE),
    re.compile(r"\b(?:gift\s+cards?|itunes\s+card|google\s+play\s+card|steam\s+card)\b", re.IGNORECASE),
    re.compile(r"\b(?:overdue\s+(?:invoice|payment|balance)|past\s+due\s+(?:invoice|payment|balance))\b", re.IGNORECASE),
    re.compile(r"\b(?:send\s+(?:money|funds|payment)|payment\s+required|settle\s+your\s+balance)\b", re.IGNORECASE),
)

# High-signal suspicious phrases commonly seen in social-engineering lures.
SUSPICIOUS_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\baccount\s+(?:suspended|locked|disabled|restricted|terminated)\b", re.IGNORECASE),
    re.compile(r"\bunusual\s+(?:sign-?in|login|activity)\b", re.IGNORECASE),
    re.compile(r"\bverify\s+(?:your\s+)?(?:identity|account)\b", re.IGNORECASE),
    re.compile(r"\bconfirm\s+(?:your\s+)?(?:identity|account\s+details?)\b", re.IGNORECASE),
    re.compile(r"\bsecurity\s+alert\b", re.IGNORECASE),
    re.compile(r"\b(?:claim\s+your\s+(?:reward|prize|refund)|you\s+have\s+won)\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class MessageFeatures:
    """Rule-extracted structural and linguistic features from a message."""

    urgency_detected: bool
    credential_request_detected: bool
    financial_request_detected: bool
    suspicious_phrases: list[str]
    embedded_urls: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "urgency_detected": self.urgency_detected,
            "credential_request_detected": self.credential_request_detected,
            "financial_request_detected": self.financial_request_detected,
            "suspicious_phrases": list(self.suspicious_phrases),
            "embedded_urls": list(self.embedded_urls),
        }


def _safe_text(text: Any) -> str:
    """Return a string for safe offline processing; non-strings/None become ''."""
    if not isinstance(text, str):
        return ""
    return text


def extract_urls(text: str) -> list[str]:
    """Extract URL candidates from text as strings without any network activity."""
    if not text:
        return []

    seen: set[str] = set()
    urls: list[str] = []

    for match in _URL_CANDIDATE_RE.finditer(text):
        candidate = _TRAILING_PUNCTUATION_RE.sub("", match.group(0))
        # Strip unmatched closing parens/brackets if internal parens were balanced.
        while candidate.endswith(")") and candidate.count(")") > candidate.count("("):
            candidate = candidate[:-1]
        while candidate.endswith("]") and candidate.count("]") > candidate.count("["):
            candidate = candidate[:-1]

        # Basic sanity check: must have a host portion after '://' or 'www.'.
        if candidate.lower().startswith(("http://", "https://")):
            after_scheme = candidate.split("://", 1)[1]
            host_part = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if not host_part or host_part.startswith((".", ":")):
                continue
        elif candidate.lower().startswith("www."):
            host_part = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if len(host_part) <= 4 or "." not in host_part[4:]:
                continue

        if candidate and candidate not in seen:
            seen.add(candidate)
            urls.append(candidate)

    return urls


def _collect_matches(patterns: tuple[re.Pattern[str], ...], text: str) -> list[str]:
    """Return deduplicated matched substrings preserving order of appearance."""
    matches: list[tuple[int, str]] = []
    seen_lower: set[str] = set()
    for pattern in patterns:
        for m in pattern.finditer(text):
            matched_str = m.group(0).strip()
            key = matched_str.lower()
            if matched_str and key not in seen_lower:
                seen_lower.add(key)
                matches.append((m.start(), matched_str))
    matches.sort(key=lambda item: item[0])
    return [value for _, value in matches]


def extract_message_features(text: Any) -> MessageFeatures:
    """Extract rule-based features from raw input safely without network I/O."""
    clean_text = _safe_text(text)
    if not clean_text.strip():
        return MessageFeatures(
            urgency_detected=False,
            credential_request_detected=False,
            financial_request_detected=False,
            suspicious_phrases=[],
            embedded_urls=[],
        )

    urgency_matches = _collect_matches(URGENCY_PATTERNS, clean_text)
    credential_matches = _collect_matches(CREDENTIAL_REQUEST_PATTERNS, clean_text)
    financial_matches = _collect_matches(FINANCIAL_REQUEST_PATTERNS, clean_text)
    suspicious_phrases = _collect_matches(SUSPICIOUS_PHRASE_PATTERNS, clean_text)
    embedded_urls = extract_urls(clean_text)

    return MessageFeatures(
        urgency_detected=bool(urgency_matches),
        credential_request_detected=bool(credential_matches),
        financial_request_detected=bool(financial_matches),
        suspicious_phrases=suspicious_phrases,
        embedded_urls=embedded_urls,
    )


_MODEL_LOCK = threading.Lock()
_MODEL_CACHE: dict[Path, Any] = {}


def reset_model_cache() -> None:
    """Clear cached model artifacts from memory."""
    with _MODEL_LOCK:
        _MODEL_CACHE.clear()


def _resolve_artifact_path(artifact_path: str | Path | None) -> Path:
    """Resolve the model artifact path without performing network requests."""
    if artifact_path is not None:
        candidate = Path(artifact_path)
    else:
        env_path = os.getenv("PHISHGUARD_MESSAGE_MODEL_PATH", "").strip()
        if env_path:
            candidate = Path(env_path)
        else:
            backend_root = Path(__file__).resolve().parents[2]
            for rel_path in (DEFAULT_MODEL_ARTIFACT_PATH, LEGACY_MODEL_ARTIFACT_PATH):
                if rel_path.is_file():
                    candidate = rel_path
                    break
                backend_relative = backend_root / rel_path
                if backend_relative.is_file():
                    candidate = backend_relative
                    break
            else:
                candidate = DEFAULT_MODEL_ARTIFACT_PATH

    if not candidate.is_file():
        raise FileNotFoundError(f"Message model artifact not found at '{candidate}'.")

    return candidate.resolve()


def _load_model(artifact_path: str | Path | None = None) -> tuple[Any, str]:
    """Load and cache the offline joblib model pipeline thread-safely."""
    resolved_path = _resolve_artifact_path(artifact_path)
    with _MODEL_LOCK:
        loaded = _MODEL_CACHE.get(resolved_path)
        if loaded is None:
            loaded = joblib.load(resolved_path)
            _MODEL_CACHE[resolved_path] = loaded

    if isinstance(loaded, dict):
        estimator = loaded.get("pipeline") or loaded.get("model") or loaded.get("classifier")
        version = str(loaded.get("model_version") or MODEL_VERSION)
        if estimator is None:
            raise ValueError(
                "Loaded model artifact dictionary does not contain a 'pipeline' or 'model' key."
            )
        return estimator, version

    return loaded, MODEL_VERSION


def _normalize_model_label(raw_label: Any) -> ModelLabel:
    """Map classifier output labels onto the expected ModelLabel literals."""
    if isinstance(raw_label, bool):
        return "phishing" if raw_label else "legitimate"
    if isinstance(raw_label, (int, float)):
        return "phishing" if int(raw_label) == 1 else "legitimate"

    label_str = str(raw_label).strip().lower()
    if label_str in {"phishing", "phish", "smishing", "1", "true"}:
        return "phishing"
    if label_str in {"legitimate", "legit", "ham", "spam", "benign", "0", "false"}:
        return "legitimate"
    return "phishing" if "phish" in label_str else "legitimate"


def _build_message_evidence(features: MessageFeatures) -> list[dict[str, Any]]:
    """Build explainable, non-conclusive evidence items from extracted features."""
    evidence: list[dict[str, Any]] = []

    if features.urgency_detected:
        evidence.append(
            {
                "id": f"ev_{uuid.uuid4().hex[:12]}",
                "type": "urgency_language",
                "title": "Urgency Language Detected",
                "description": (
                    "Urgency or time-pressure phrasing was detected, which is a common "
                    "social-engineering indicator used to rush recipients before verification. "
                    "This indicator alone does not establish intent."
                ),
                "severity": "medium",
                "source": ANALYZER_SOURCE,
            }
        )

    if features.credential_request_detected:
        evidence.append(
            {
                "id": f"ev_{uuid.uuid4().hex[:12]}",
                "type": "credential_request",
                "title": "Credential or Verification Code Request",
                "description": (
                    "Language requesting passwords, PINs, or one-time verification codes was "
                    "detected, which is a high-risk credential harvesting indicator. "
                    "Sender context and authentication checks are still required."
                ),
                "severity": "high",
                "source": ANALYZER_SOURCE,
            }
        )

    if features.financial_request_detected:
        evidence.append(
            {
                "id": f"ev_{uuid.uuid4().hex[:12]}",
                "type": "financial_request",
                "title": "Financial or Payment Request Language",
                "description": (
                    "References to wire transfers, gift cards, or overdue payments were detected, "
                    "which is a common payment-fraud indicator in social-engineering lures. "
                    "Legitimate billing notices may also contain similar terms."
                ),
                "severity": "medium",
                "source": ANALYZER_SOURCE,
            }
        )

    if features.suspicious_phrases:
        evidence.append(
            {
                "id": f"ev_{uuid.uuid4().hex[:12]}",
                "type": "suspicious_phrases",
                "title": "Social-Engineering Lure Phrases",
                "description": (
                    f"Matched {len(features.suspicious_phrases)} suspicious phrase indicator(s) "
                    f"({', '.join(features.suspicious_phrases)}) commonly observed in phishing lures; "
                    "phrase matching alone is not definitive."
                ),
                "severity": "medium",
                "source": ANALYZER_SOURCE,
            }
        )

    if features.embedded_urls:
        evidence.append(
            {
                "id": f"ev_{uuid.uuid4().hex[:12]}",
                "type": "embedded_urls",
                "title": "Embedded URLs Present in Message",
                "description": (
                    f"Extracted {len(features.embedded_urls)} embedded URL indicator(s) from the "
                    "message body for downstream inspection. No outbound network requests were made."
                ),
                "severity": "low",
                "source": ANALYZER_SOURCE,
            }
        )

    return evidence


def analyze_message(
    text: Any,
    artifact_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run offline rule feature extraction and ML model inference with missing-model fallback."""
    clean_text = _safe_text(text)
    features = extract_message_features(clean_text)
    evidence = _build_message_evidence(features)

    try:
        model, model_version = _load_model(artifact_path)
    except FileNotFoundError:
        return {
            "model_prediction": "inconclusive",
            "model_confidence": 0.0,
            "phishing_probability": None,
            "model_available": False,
            "features": features.to_dict(),
            "evidence": evidence,
            "model_version": "unavailable-fallback",
        }

    probabilities = model.predict_proba([clean_text])[0]
    classes = [str(c).strip().lower() for c in getattr(model, "classes_", ["legitimate", "phishing"])]
    best_idx = max(range(len(probabilities)), key=lambda idx: float(probabilities[idx]))
    prediction = _normalize_model_label(classes[best_idx])
    confidence = float(max(0.0, min(1.0, float(probabilities[best_idx]))))

    if "phishing" in classes:
        phish_prob = float(probabilities[classes.index("phishing")])
    elif "1" in classes:
        phish_prob = float(probabilities[classes.index("1")])
    else:
        phish_prob = confidence if prediction == "phishing" else 1.0 - confidence

    return {
        "model_prediction": prediction,
        "model_confidence": confidence,
        "phishing_probability": round(max(0.0, min(1.0, phish_prob)), 4),
        "model_available": True,
        "features": features.to_dict(),
        "evidence": evidence,
        "model_version": model_version,
    }


def validate_and_read_txt_bytes(
    raw_bytes: bytes,
    *,
    filename: str | None = None,
    max_bytes: int = MAX_TXT_FILE_BYTES,
) -> str:
    """Validate a plain-text .txt payload (<= 1 MB, no .eml/.pdf or binary bytes)."""
    if filename is not None:
        suffix = Path(filename).suffix.lower()
        if suffix in REJECTED_FILE_EXTENSIONS or suffix != ".txt":
            raise MessageFileValidationError(
                f"Unsupported file extension '{suffix or '(none)'}'. Only plain-text '.txt' files are accepted."
            )

    if len(raw_bytes) > max_bytes:
        raise MessageFileValidationError(
            f"File exceeds maximum allowed size of {max_bytes} bytes (1 MB)."
        )

    if raw_bytes.lstrip().startswith(b"%PDF-"):
        raise MessageFileValidationError("PDF content is not supported; provide a plain-text '.txt' file.")

    if b"\x00" in raw_bytes:
        raise MessageFileValidationError("Binary content detected; only plain-text UTF-8 '.txt' files are accepted.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MessageFileValidationError(
            "File is not valid UTF-8 plain text."
        ) from exc

    # Reject non-whitespace control characters common in binary formats.
    for ch in text:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            raise MessageFileValidationError(
                "File contains non-text control characters; only plain-text '.txt' files are accepted."
            )

    if not text.strip():
        raise MessageFileValidationError("Submitted '.txt' file is empty.")

    return text


def analyze_message_file(
    file_path: str | Path,
    *,
    artifact_path: str | Path | None = None,
    max_bytes: int = MAX_TXT_FILE_BYTES,
) -> dict[str, Any]:
    """Validate a .txt file on disk (<= 1 MB) and run offline message analysis."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Message file not found: '{path}'.")

    suffix = path.suffix.lower()
    if suffix in REJECTED_FILE_EXTENSIONS or suffix != ".txt":
        raise MessageFileValidationError(
            f"Unsupported file extension '{suffix or '(none)'}'. Only plain-text '.txt' files are accepted."
        )

    if path.stat().st_size > max_bytes:
        raise MessageFileValidationError(
            f"File exceeds maximum allowed size of {max_bytes} bytes (1 MB)."
        )

    raw_bytes = path.read_bytes()
    text = validate_and_read_txt_bytes(raw_bytes, filename=path.name, max_bytes=max_bytes)
    return analyze_message(text, artifact_path=artifact_path)


def to_threat_evidence_items(raw_evidence: list[dict[str, Any]]) -> list[ThreatEvidenceItem]:
    """Convert raw message evidence dicts to Pydantic `EvidenceItem` (`source='message'`)."""
    severity_weights = {"info": 0.12, "low": 0.25, "medium": 0.48, "high": 0.72, "critical": 0.90}
    return [
        ThreatEvidenceItem(
            id=str(item["id"]),
            source="message",
            category=str(item["type"]),
            detail=str(item["description"]),
            weight=severity_weights.get(str(item.get("severity", "low")), 0.25),
            indicator_only=True,
        )
        for item in raw_evidence
    ]
