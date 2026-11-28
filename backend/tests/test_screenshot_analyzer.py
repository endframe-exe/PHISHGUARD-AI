"""Tests for screenshot OCR, pHash similarity, and POST /api/analyze/screenshot."""

from __future__ import annotations

import io
from pathlib import Path

import pytesseract
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import Brand, BrandAsset
from app.main import app
from app.services.screenshot_analyzer import (
    MAX_SCREENSHOT_BYTES,
    analyze_screenshot_bytes,
)

client = TestClient(app)


def _make_sample_image_bytes(fmt: str = "PNG") -> bytes:
    img = Image.new("RGB", (240, 120), color=(245, 248, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([10, 10, 230, 50], fill=(15, 70, 160))
    draw.rectangle([20, 65, 180, 95], fill=(220, 225, 235))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_screenshot_endpoint_with_mocked_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: (
            "PayPal Security Alert: Account suspended. "
            "Verify your password immediately at https://paypal-login-check.xyz/auth"
        ),
    )

    png_bytes = _make_sample_image_bytes("PNG")
    resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("capture.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["image_format"] == "png"
    assert body["ocr_status"] == "available"
    assert len(body["phash_hex"]) == 16
    assert body["extracted_urls"] == ["https://paypal-login-check.xyz/auth"]

    report = body["report"]
    assert report["risk_score"] >= 50
    assert report["suspected_brand"] == "PayPal"
    assert len(report["evidence"]) >= 3


def test_missing_tesseract_binary_degrades_gracefully_with_limitation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    def _missing_tesseract(_img: object) -> str:
        raise pytesseract.TesseractNotFoundError()

    monkeypatch.setattr(pytesseract, "image_to_string", _missing_tesseract)

    jpg_bytes = _make_sample_image_bytes("JPEG")
    resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("shot.jpg", jpg_bytes, "image/jpeg")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["image_format"] == "jpeg"
    assert body["ocr_status"] == "unavailable"
    assert body["extracted_urls"] == []
    assert any("Tesseract OCR" in lim for lim in body["report"]["limitations"])


def test_perceptual_hash_similarity_against_curated_brand_assets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: "Sign in to continue",
    )

    sample_bytes = _make_sample_image_bytes("PNG")
    ref_path = tmp_path / "sbi_login_ref.png"
    ref_path.write_bytes(sample_bytes)

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        brand = Brand(name="SBI", display_name="State Bank of India", category="finance")
        session.add(brand)
        session.flush()
        session.add(
            BrandAsset(
                brand_id=brand.id,
                asset_type="login_screenshot",
                storage_path=str(ref_path),
            )
        )
        session.commit()

        res = analyze_screenshot_bytes(sample_bytes, session=session)
        assert res.report.suspected_brand == "SBI"
        phash_items = [
            ev for ev in res.report.evidence if ev.category == "visual_phash_similarity"
        ]
        assert len(phash_items) == 1
        assert phash_items[0].source == "screenshot"
        assert phash_items[0].indicator_only is True
        assert "not a custom vision model" in phash_items[0].detail.lower()


def test_screenshot_rejects_invalid_file_type_and_oversized_upload() -> None:
    bad_file = client.post(
        "/api/analyze/screenshot",
        files={"file": ("fake.png", b"%PDF-1.7 disguised", "image/png")},
    )
    assert bad_file.status_code == 422

    oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (MAX_SCREENSHOT_BYTES + 10))
    too_big = client.post(
        "/api/analyze/screenshot",
        files={"file": ("big.png", oversized, "image/png")},
    )
    assert too_big.status_code == 413
