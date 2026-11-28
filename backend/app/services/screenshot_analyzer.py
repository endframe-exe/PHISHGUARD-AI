"""Static screenshot analyzer using Tesseract OCR and ImageHash perceptual hashing.

Validates PNG/JPEG uploads up to 5 MB via magic bytes and Pillow, extracts
visible text via Tesseract OCR (degrading gracefully with a `limitations` entry
if Tesseract is missing), computes perceptual hash (`phash`) similarity against
curated `brand_assets`, and routes extracted text/URLs into brand, message, and
Phishing DNA pipelines. Visual similarity is strictly a supporting indicator.
"""

from __future__ import annotations

import io
import logging
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

import imagehash
import pytesseract
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Brand, BrandAsset
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    EvidenceItem,
    PhishingDNAReport,
    ThreatExplanation,
)
from app.services.attack_chain import correlate_attack_chain
from app.services.brand_analyzer import analyze_brand, load_brand_records
from app.services.gemini_explainer import generate_gemini_explanation
from app.services.message_analyzer import (
    _build_message_evidence,
    extract_message_features,
    extract_urls,
    to_threat_evidence_items,
)
from app.services.risk_engine import compute_risk_assessment
from app.services.url_analyzer import UrlValidationError, analyze_url

logger = logging.getLogger(__name__)

MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024  # 5 MB
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
DEFAULT_PHASH_THRESHOLD = 10


class ScreenshotValidationError(ValueError):
    """Raised when uploaded screenshot fails size or PNG/JPEG validation."""


class ScreenshotTooLargeError(ScreenshotValidationError):
    """Raised when uploaded screenshot exceeds 5 MB."""


class ScreenshotAnalysisResponse(BaseModel):
    """Response payload for `POST /api/analyze/screenshot`."""

    image_format: Literal["png", "jpeg"]
    phash_hex: str
    ocr_status: Literal["available", "unavailable"]
    extracted_urls: list[str] = Field(default_factory=list)
    report: PhishingDNAReport


def validate_screenshot_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_SCREENSHOT_BYTES,
) -> tuple[Literal["png", "jpeg"], Image.Image]:
    """Validate PNG/JPEG magic bytes, enforce 5 MB cap, and open Pillow Image."""
    if not image_bytes:
        raise ScreenshotValidationError("Uploaded screenshot file is empty.")
    if len(image_bytes) > max_bytes:
        raise ScreenshotTooLargeError(
            f"Uploaded screenshot exceeds maximum allowed size of {max_bytes} bytes (5 MB)."
        )

    if image_bytes.startswith(_PNG_MAGIC):
        detected_fmt: Literal["png", "jpeg"] = "png"
    elif image_bytes.startswith(_JPEG_MAGIC):
        detected_fmt = "jpeg"
    else:
        raise ScreenshotValidationError(
            "Invalid image format: only PNG and JPEG files (verified by magic bytes) are accepted."
        )

    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
        rgb_img = img.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScreenshotValidationError(
            "Image header matched PNG/JPEG magic bytes, but Pillow failed to decode pixel data."
        ) from exc

    return detected_fmt, rgb_img


def extract_ocr_text(pil_image: Image.Image) -> tuple[str, Literal["available", "unavailable"], list[str]]:
    """Run Tesseract OCR on image, returning (text, status, limitations)."""
    try:
        text = pytesseract.image_to_string(pil_image) or ""
        return text.strip(), "available", []
    except (pytesseract.TesseractNotFoundError, FileNotFoundError, OSError) as exc:
        logger.warning("Tesseract OCR binary unavailable (%s); skipping OCR.", type(exc).__name__)
        return (
            "",
            "unavailable",
            [
                "Tesseract OCR binary is unavailable in this environment; screenshot text extraction was skipped."
            ],
        )
    except pytesseract.TesseractError as exc:
        logger.warning("Tesseract OCR failed (%s); skipping OCR.", type(exc).__name__)
        return (
            "",
            "unavailable",
            [
                f"Tesseract OCR failed ({type(exc).__name__}); screenshot text extraction was skipped."
            ],
        )


def _load_curated_brand_phashes(
    session: Session | None = None,
    reference_phashes: Sequence[tuple[str, str]] | None = None,
) -> list[tuple[str, imagehash.ImageHash]]:
    """Load curated brand perceptual hashes from explicit pairs or local `brand_assets`."""
    loaded: list[tuple[str, imagehash.ImageHash]] = []
    for brand_name, hex_hash in reference_phashes or ():
        try:
            loaded.append((brand_name, imagehash.hex_to_hash(hex_hash)))
        except ValueError as exc:
            logger.debug("Skipping invalid reference phash (%s).", type(exc).__name__)

    if session is not None:
        rows = session.execute(
            select(Brand.name, BrandAsset.storage_path).join(
                BrandAsset, Brand.id == BrandAsset.brand_id
            )
        ).all()
        for brand_name, storage_path in rows:
            if not storage_path:
                continue
            asset_file = Path(storage_path)
            if asset_file.is_file():
                try:
                    with Image.open(asset_file) as ref_img:
                        loaded.append((brand_name, imagehash.phash(ref_img.convert("RGB"))))
                except (OSError, ValueError) as exc:
                    logger.debug("Skipping unreadable brand asset (%s).", type(exc).__name__)

    return loaded


def analyze_screenshot_bytes(
    image_bytes: bytes,
    *,
    session: Session | None = None,
    reference_phashes: Sequence[tuple[str, str]] | None = None,
    phash_threshold: int = DEFAULT_PHASH_THRESHOLD,
    max_bytes: int = MAX_SCREENSHOT_BYTES,
) -> ScreenshotAnalysisResponse:
    """Validate screenshot, run OCR + pHash similarity, and build PhishingDNAReport."""
    image_format, pil_img = validate_screenshot_bytes(image_bytes, max_bytes=max_bytes)
    computed_phash = imagehash.phash(pil_img)
    phash_hex = str(computed_phash)

    ocr_text, ocr_status, extra_limitations = extract_ocr_text(pil_img)
    extracted_urls = extract_urls(ocr_text) if ocr_text else []

    evidence: list[EvidenceItem] = []

    # 1. Perceptual hash comparison against curated brand_assets
    curated_phashes = _load_curated_brand_phashes(session, reference_phashes)
    suspected_brand: str | None = None
    if not curated_phashes:
        extra_limitations.append(
            "No local curated brand_assets reference images/phashes were available for visual similarity comparison."
        )
    else:
        best_match: tuple[str, int] | None = None
        for brand_name, ref_hash in curated_phashes:
            dist = int(computed_phash - ref_hash)
            if dist <= phash_threshold and (best_match is None or dist < best_match[1]):
                best_match = (brand_name, dist)

        if best_match is not None:
            matched_brand, hamming_dist = best_match
            suspected_brand = matched_brand
            similarity_weight = round(max(0.30, 0.70 - (hamming_dist * 0.04)), 3)
            evidence.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="screenshot",
                    category="visual_phash_similarity",
                    detail=(
                        f"Screenshot perceptual hash (pHash) is within Hamming distance {hamming_dist} "
                        f"of curated '{matched_brand}' asset. Visual similarity is strictly a supporting "
                        "indicator only (not a custom vision model or definitive proof of impersonation)."
                    ),
                    weight=similarity_weight,
                    indicator_only=True,
                )
            )

    # 2. Message & Brand signal extraction on OCR text / extracted URLs
    first_url = extracted_urls[0] if extracted_urls else None
    url_analysis = None
    if first_url:
        try:
            url_analysis = analyze_url(first_url)
            for ev in url_analysis.evidence:
                evidence.append(
                    EvidenceItem(
                        id=ev.id,
                        source="url",
                        category=ev.type,
                        detail=ev.description,
                        weight=0.45 if ev.severity in {"medium", "high"} else 0.25,
                        indicator_only=True,
                    )
                )
        except UrlValidationError:
            url_analysis = None

    if ocr_text:
        msg_features = extract_message_features(ocr_text)
        msg_ev = to_threat_evidence_items(_build_message_evidence(msg_features))
        evidence.extend(msg_ev)

        if first_url:
            brand_ev = analyze_brand(
                first_url, extracted_text=ocr_text, session=session
            )
            evidence.extend(brand_ev)
        else:
            # Check brand keyword presence in OCR text even without a URL
            lowered_ocr = ocr_text.lower()
            for rec in load_brand_records(session):
                if any(kw in lowered_ocr for kw in rec.keywords):
                    if suspected_brand is None:
                        suspected_brand = rec.name
                    evidence.append(
                        EvidenceItem(
                            id=f"ev_{uuid.uuid4().hex[:12]}",
                            source="brand",
                            category="ocr_brand_reference",
                            detail=(
                                f"OCR text references '{rec.name}'. Brand mention in screenshot text "
                                "is a supporting indicator only and not definitive proof of impersonation."
                            ),
                            weight=0.35,
                            indicator_only=True,
                        )
                    )
                    break

    # 3. Correlate attack chain & compute deterministic risk/confidence
    ocr_only_ev = [ev for ev in evidence if ev.source == "screenshot"]
    brand_only_ev = [ev for ev in evidence if ev.source == "brand"]
    chain = correlate_attack_chain(
        url=url_analysis.normalized_url if url_analysis else first_url,
        url_analysis=url_analysis,
        brand_evidence=brand_only_ev,
        ocr_evidence=ocr_only_ev,
        ocr_text=ocr_text or None,
    )
    if suspected_brand is None and chain.detected_brands:
        suspected_brand = chain.detected_brands[0]

    checked = ["screenshot"]
    if ocr_status == "available":
        checked.append("brand")
        if first_url:
            checked.append("url")
    skipped = [ch for ch in ("url", "message", "qr") if ch not in checked]

    risk_res = compute_risk_assessment(
        evidence,
        checked_channels=checked,
        skipped_channels=skipped,
        external_reputation_status="not_checked",
        extra_limitations=extra_limitations,
    )
    intent_model = AttackerIntentHypothesis.model_validate(chain.attacker_intent)
    explanation_res = generate_gemini_explanation(
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence=evidence,
        attacker_intent=intent_model,
        limitations=risk_res.limitations,
        attack_graph=chain.attack_graph,
    )

    classification = (
        "likely_phishing"
        if risk_res.risk_score >= 65
        else ("suspicious" if risk_res.risk_score >= 30 else "low_risk_or_benign")
    )

    report = PhishingDNAReport(
        incident_id=f"inc_{uuid.uuid4().hex[:16]}",
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        threat_classification=classification,
        suspected_brand=suspected_brand,
        evidence=evidence,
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

    return ScreenshotAnalysisResponse(
        image_format=image_format,
        phash_hex=phash_hex,
        ocr_status=ocr_status,
        extracted_urls=extracted_urls,
        report=report,
    )
