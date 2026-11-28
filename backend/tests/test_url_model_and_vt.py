"""Unit tests for ml/train_url_model.py and app/services/virustotal.py."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import ModelMetadata
from app.services.virustotal import check_url_reputation, encode_vt_url_id
from ml.train_url_model import MODEL_NAME, MODEL_VERSION, train_url_model


def test_train_url_model_compares_models_and_logs_metadata(tmp_path: Path) -> None:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    artifact_path = tmp_path / "url_baseline_v1.joblib"

    with Session(engine) as session:
        result = train_url_model(artifact_path=artifact_path, session=session)
        assert artifact_path.is_file()
        assert result.logged_to_db is True
        assert result.selected_algorithm in {"logistic_regression", "random_forest"}
        assert "logistic_regression" in result.comparison
        assert "random_forest" in result.comparison
        assert 0.0 <= result.precision <= 1.0
        assert 0.0 <= result.recall <= 1.0
        assert 0.0 <= result.f1 <= 1.0
        assert 0.0 <= result.false_positive_rate <= 1.0

        row = session.scalar(
            select(ModelMetadata).where(
                ModelMetadata.model_name == MODEL_NAME,
                ModelMetadata.model_version == MODEL_VERSION,
            )
        )
        assert row is not None
        assert row.precision_score == result.precision
        assert row.recall_score == result.recall
        assert row.f1_score == result.f1
        notes = json.loads(row.notes or "{}")
        assert "false_positive_rate" in notes
        assert "confusion_matrix" in notes


def test_virustotal_missing_api_key(monkeypatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    res = asyncio.run(check_url_reputation("https://example.com"))
    assert res.status == "unavailable"
    assert res.evidence == []
    assert any("VIRUSTOTAL_API_KEY" in item for item in res.limitations)


def test_virustotal_rate_limited_429() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": {"message": "Quota exceeded"}})

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
            return await check_url_reputation(
                "https://paypal-verify.xyz/login",
                api_key="dummy-key",
                client=client,
            )

    res = asyncio.run(_run())
    assert res.status == "rate_limited"
    assert res.evidence == []
    assert any("429" in item for item in res.limitations)


def test_virustotal_timeout_and_server_failure() -> None:
    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout", request=request)

    async def _run_timeout():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_timeout_handler)) as client:
            return await check_url_reputation(
                "https://example.com",
                api_key="dummy-key",
                client=client,
            )

    timeout_res = asyncio.run(_run_timeout())
    assert timeout_res.status == "unavailable"
    assert any("timed out" in item.lower() for item in timeout_res.limitations)

    def _error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    async def _run_503():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_error_handler)) as client:
            return await check_url_reputation(
                "https://example.com",
                api_key="dummy-key",
                client=client,
            )

    err_res = asyncio.run(_run_503())
    assert err_res.status == "unavailable"
    assert any("503" in item for item in err_res.limitations)


def test_virustotal_available_with_malicious_consensus() -> None:
    target = "https://paypal-verify.xyz/login"
    expected_id = encode_vt_url_id(target)

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith(f"/urls/{expected_id}")
        assert request.headers.get("x-apikey") == "dummy-key"
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 9,
                            "suspicious": 2,
                            "harmless": 55,
                            "undetected": 10,
                        }
                    }
                }
            },
        )

    async def _run_ok():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler)) as client:
            return await check_url_reputation(target, api_key="dummy-key", client=client)

    res = asyncio.run(_run_ok())
    assert res.status == "available"
    assert res.stats["malicious"] == 9
    assert len(res.evidence) == 1
    assert res.evidence[0].source == "virustotal"
    assert res.evidence[0].indicator_only is True
    assert res.limitations == []
