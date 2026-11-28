"""Tests for QR code scanning service and POST /api/analyze/qr endpoint."""

from __future__ import annotations

import io
import socket
import urllib.request

import httpx
import pytest
import qrcode
from fastapi.testclient import TestClient
from PIL import Image

from app.main import app
from app.services.qr_scanner import MAX_QR_IMAGE_BYTES

client = TestClient(app)


def _make_qr_bytes(payload: str, fmt: str = "PNG") -> bytes:
    qr = qrcode.QRCode(box_size=8, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_analyze_qr_valid_url_png_and_jpeg_zero_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    png_bytes = _make_qr_bytes("https://sbi-login-check.xyz/kyc", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["image_format"] == "png"
    assert body["payload_type"] == "url"
    assert body["decoded_payload"] == "https://sbi-login-check.xyz/kyc"

    report = body["report"]
    assert report["incident_id"].startswith("inc_")
    assert report["risk_score"] >= 50
    assert report["suspected_brand"] == "SBI"
    assert len(report["evidence"]) >= 2
    assert any(ev["source"] == "qr" for ev in report["evidence"])
    assert len(report["attack_graph"]["nodes"]) >= 3

    jpg_bytes = _make_qr_bytes("https://example.com/about", fmt="JPEG")
    jpg_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.jpg", jpg_bytes, "image/jpeg")},
    )
    assert jpg_resp.status_code == 200
    assert jpg_resp.json()["image_format"] == "jpeg"
    assert jpg_resp.json()["payload_type"] == "url"

    # Also verify analyze_qr_bytes directly with all socket/DNS/HTTP calls forbidden.
    from app.services.qr_scanner import analyze_qr_bytes

    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("QR analyzer must never fetch or open decoded URLs.")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)
    monkeypatch.setattr(httpx.Client, "request", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "request", _forbid)

    direct_res = analyze_qr_bytes(png_bytes)
    assert direct_res.payload_type == "url"
    assert direct_res.report.suspected_brand == "SBI"


def test_analyze_qr_non_url_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    png_bytes = _make_qr_bytes("WIFI:S:OfficeGuest;T:WPA;P:pass1234;;", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("wifi.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["payload_type"] == "text"
    assert body["decoded_payload"].startswith("WIFI:")
    assert body["report"]["threat_classification"] == "non_url_qr_payload"


def test_analyze_qr_rejects_disguised_invalid_file_type_and_empty_qr() -> None:
    # PDF bytes disguised with .png filename must be rejected by magic-byte check
    fake_png = client.post(
        "/api/analyze/qr",
        files={"file": ("evil.png", b"%PDF-1.7 not a png", "image/png")},
    )
    assert fake_png.status_code == 422

    # Valid blank PNG with no QR code
    blank_buf = io.BytesIO()
    Image.new("RGB", (120, 120), color="white").save(blank_buf, format="PNG")
    no_qr = client.post(
        "/api/analyze/qr",
        files={"file": ("blank.png", blank_buf.getvalue(), "image/png")},
    )
    assert no_qr.status_code == 422


def test_analyze_qr_rejects_oversized_file() -> None:
    oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (MAX_QR_IMAGE_BYTES + 10))
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("huge.png", oversized, "image/png")},
    )
    assert resp.status_code == 413
