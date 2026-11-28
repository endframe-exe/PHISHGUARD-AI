"""Static QR image validation, OpenCV decoding, and Phishing DNA analysis.

Validates PNG/JPG magic bytes server-side (<= 5 MB), decodes QR payloads with
OpenCV `QRCodeDetector`, classifies URL vs non-URL text payloads, and runs
offline URL + Brand + Attack Chain + Risk Engine + Explainer pipelines.
NEVER fetches or opens decoded QR destinations.
"""

from __future__ import annotations

import re
import uuid
from typing import Literal

import cv2
import numpy as np
from pydantic import BaseModel, Field

from app.db.seed_brands import BRAND_SEEDS
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    EvidenceItem,
    PhishingDNAReport,
    ThreatExplanation,
)
from app.services.attack_chain import correlate_attack_chain
from app.services.brand_analyzer import analyze_brand
from app.services.gemini_explainer import generate_gemini_explanation
from app.services.risk_engine import compute_risk_assessment
from app.services.url_analyzer import UrlValidationError, analyze_url

MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"

_HTTP_URL_RE = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)

_URL_SEVERITY_WEIGHTS: dict[str, float] = {
    "info": 0.12,
    "low": 0.28,
    "medium": 0.50,
    "high": 0.78,
}


class QrImageValidationError(ValueError):
    """Raised when uploaded file fails size or PNG/JPEG magic-byte validation."""


class QrImageTooLargeError(QrImageValidationError):
    """Raised when uploaded QR image exceeds 5 MB."""


class QrDecodeError(ValueError):
    """Raised when no readable QR code can be decoded from a valid image."""


class QrAnalysisResponse(BaseModel):
    """Response payload for `POST /api/analyze/qr`."""

    image_format: Literal["png", "jpeg"]
    payload_type: Literal["url", "text"]
    decoded_payload: str
    report: PhishingDNAReport = Field(
        ..., description="Unified Phishing DNA report for the decoded QR payload."
    )


def validate_qr_image_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_QR_IMAGE_BYTES,
) -> tuple[Literal["png", "jpeg"], np.ndarray]:
    """Validate PNG/JPEG magic bytes, enforce size cap, and decode image buffer."""
    if not image_bytes:
        raise QrImageValidationError("Uploaded image file is empty.")
    if len(image_bytes) > max_bytes:
        raise QrImageTooLargeError(
            f"Uploaded image exceeds maximum allowed size of {max_bytes} bytes (5 MB)."
        )

    if image_bytes.startswith(_PNG_MAGIC):
        detected_fmt: Literal["png", "jpeg"] = "png"
    elif image_bytes.startswith(_JPEG_MAGIC):
        detected_fmt = "jpeg"
    else:
        raise QrImageValidationError(
            "Invalid image format: only PNG and JPEG files (verified by magic bytes) are accepted."
        )

    np_buf = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(np_buf, cv2.IMREAD_COLOR)
    if img is None or img.size == 0:
        raise QrImageValidationError(
            "Image header matched PNG/JPEG magic bytes, but pixel decoding failed."
        )
    return detected_fmt, img


def decode_qr_from_image(img: np.ndarray) -> str:
    """Decode a QR code payload from an OpenCV image array."""
    detector = cv2.QRCodeDetector()
    decoded_text, _, _ = detector.detectAndDecode(img)
    if decoded_text and decoded_text.strip():
        return decoded_text.strip()

    # Retry on grayscale / padded border in case QR lacks quiet zone
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if len(img.shape) == 3 else img
    padded = cv2.copyMakeBorder(gray, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255)
    decoded_text, _, _ = detector.detectAndDecode(padded)
    if decoded_text and decoded_text.strip():
        return decoded_text.strip()

    raise QrDecodeError("No readable QR code detected in the uploaded image.")


def is_url_payload(payload: str) -> bool:
    """Identify whether a decoded QR payload is an HTTP/HTTPS URL candidate."""
    stripped = payload.strip()
    if any(ch.isspace() for ch in stripped):
        return False
    return bool(_HTTP_URL_RE.match(stripped))


def analyze_qr_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_QR_IMAGE_BYTES,
) -> QrAnalysisResponse:
    """Validate PNG/JPEG bytes, decode QR, and run offline Phishing DNA pipeline."""
    image_format, img = validate_qr_image_bytes(image_bytes, max_bytes=max_bytes)
    decoded = decode_qr_from_image(img)
    incident_id = f"inc_{uuid.uuid4().hex[:16]}"

    if is_url_payload(decoded):
        try:
            url_res = analyze_url(decoded)
            normalized_url = url_res.normalized_url
            url_evidence = [
                EvidenceItem(
                    id=ev.id,
                    source="url",
                    category=ev.type,
                    detail=ev.description,
                    weight=_URL_SEVERITY_WEIGHTS.get(ev.severity, 0.25),
                    indicator_only=True,
                )
                for ev in url_res.evidence
            ]
            brand_evidence = analyze_brand(normalized_url)
            qr_ev = EvidenceItem(
                id=f"ev_{uuid.uuid4().hex[:12]}",
                source="qr",
                category="qr_url_payload",
                detail=f"QR code decoded to URL '{normalized_url}' (analyzed statically without fetching).",
                weight=0.20,
                indicator_only=True,
            )
            all_evidence = [qr_ev] + url_evidence + brand_evidence

            chain = correlate_attack_chain(
                url=normalized_url,
                url_analysis=url_res,
                brand_evidence=brand_evidence,
                qr_evidence=[qr_ev],
                qr_text=decoded,
            )
            risk_res = compute_risk_assessment(
                all_evidence,
                checked_channels=["qr", "url", "brand"],
                skipped_channels=["message", "screenshot"],
                external_reputation_status="not_checked",
            )
            intent_model = AttackerIntentHypothesis.model_validate(chain.attacker_intent)
            explanation_res = generate_gemini_explanation(
                risk_score=risk_res.risk_score,
                severity=risk_res.severity,
                confidence_score=risk_res.confidence_score,
                confidence_level=risk_res.confidence_level,
                evidence=all_evidence,
                attacker_intent=intent_model,
                limitations=risk_res.limitations,
                attack_graph=chain.attack_graph,
            )

            suspected_brand = chain.detected_brands[0] if chain.detected_brands else None
            if suspected_brand is None and brand_evidence:
                detail_blob = " ".join(ev.detail for ev in brand_evidence)
                for seed in BRAND_SEEDS:
                    if f"'{seed.name}'" in detail_blob:
                        suspected_brand = seed.name
                        break
            classification = (
                "likely_phishing"
                if risk_res.risk_score >= 65
                else ("suspicious" if risk_res.risk_score >= 30 else "low_risk_or_benign")
            )

            report = PhishingDNAReport(
                incident_id=incident_id,
                risk_score=risk_res.risk_score,
                severity=risk_res.severity,
                confidence_score=risk_res.confidence_score,
                confidence_level=risk_res.confidence_level,
                threat_classification=classification,
                suspected_brand=suspected_brand,
                evidence=all_evidence,
                attack_graph=AttackGraph.model_validate(chain.attack_graph),
                attacker_intent=intent_model,
                explanation=ThreatExplanation(
                    headline=explanation_res.headline,
                    narrative=explanation_res.narrative,
                    attacker_intent_hypothesis=explanation_res.attacker_intent_summary,
                    recommended_action=" ".join(explanation_res.recommended_actions),
                    confidence_note=explanation_res.confidence_note,
                    generation_mode=explanation_res.generation_mode,
                ),
                recommended_actions=explanation_res.recommended_actions,
                limitations=explanation_res.limitations,
                external_reputation_status="not_checked",
            )
            return QrAnalysisResponse(
                image_format=image_format,
                payload_type="url",
                decoded_payload=normalized_url,
                report=report,
            )
        except UrlValidationError:
            # Fall through to non-URL text handling if URL syntax is invalid.
            pass

    # Non-URL QR payload (e.g., plain text, WiFi, vCard, UPI URI)
    qr_text_ev = EvidenceItem(
        id=f"ev_{uuid.uuid4().hex[:12]}",
        source="qr",
        category="qr_non_url_payload",
        detail="QR code contains a non-HTTP/HTTPS text payload; no URL navigation target was detected.",
        weight=0.10,
        indicator_only=True,
    )
    risk_res = compute_risk_assessment(
        [qr_text_ev],
        checked_channels=["qr"],
        skipped_channels=["url", "brand", "message", "screenshot"],
        external_reputation_status="not_checked",
    )
    intent_model = AttackerIntentHypothesis(
        primary_objective="undetermined_or_benign",
        supporting_evidence_ids=[qr_text_ev.id],
        label="hypothesis_not_proof",
        disclaimer=(
            "Analytical hypothesis inferred from static QR payload inspection; "
            "non-URL payloads are not fetched or executed."
        ),
    )
    explanation_res = generate_gemini_explanation(
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence=[qr_text_ev],
        attacker_intent=intent_model,
        limitations=risk_res.limitations,
    )
    report = PhishingDNAReport(
        incident_id=incident_id,
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        threat_classification="non_url_qr_payload",
        suspected_brand=None,
        evidence=[qr_text_ev],
        attack_graph=AttackGraph(),
        attacker_intent=intent_model,
        explanation=ThreatExplanation(
            headline=explanation_res.headline,
            narrative=explanation_res.narrative,
            attacker_intent_hypothesis=explanation_res.attacker_intent_summary,
            recommended_action=" ".join(explanation_res.recommended_actions),
            confidence_note=explanation_res.confidence_note,
            generation_mode=explanation_res.generation_mode,
        ),
        recommended_actions=explanation_res.recommended_actions,
        limitations=explanation_res.limitations,
        external_reputation_status="not_checked",
    )
    return QrAnalysisResponse(
        image_format=image_format,
        payload_type="text",
        decoded_payload=decoded,
        report=report,
    )
