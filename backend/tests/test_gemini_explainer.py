"""Unit tests for app/services/gemini_explainer.py (all Gemini calls mocked)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.schemas.threat import AttackerIntentHypothesis, EvidenceItem
from app.services.gemini_explainer import (
    GeminiExplanationResult,
    generate_gemini_explanation,
)


def _sample_inputs() -> dict[str, Any]:
    return {
        "risk_score": 82,
        "severity": "critical",
        "confidence_score": 0.86,
        "confidence_level": "high",
        "evidence": [
            EvidenceItem(
                id="ev_url_1",
                source="url",
                category="idn_punycode",
                detail="Punycode hostname detected.",
                weight=0.68,
                indicator_only=True,
            ),
            EvidenceItem(
                id="ev_brand_1",
                source="brand",
                category="brand_homograph_lookalike",
                detail="Hostname visually resembles Apple.",
                weight=0.85,
                indicator_only=True,
            ),
        ],
        "attacker_intent": AttackerIntentHypothesis(
            primary_objective="credential_harvesting",
            supporting_evidence_ids=["ev_url_1", "ev_brand_1"],
            label="hypothesis_not_proof",
            disclaimer="Hypothesis inferred from static indicators.",
        ),
        "limitations": [
            "VirusTotal reputation check was unavailable.",
            "No OCR screenshot was supplied.",
        ],
        "attack_graph": {
            "nodes": [
                {"id": "channel_url", "type": "infrastructure", "label": "Target URL"},
                {"id": "brand_apple", "type": "brand_target", "label": "Impersonated Brand: Apple"},
            ],
            "edges": [
                {
                    "source": "channel_url",
                    "relation": "spoofs_brand",
                    "target": "brand_apple",
                    "evidence_ids": ["ev_brand_1"],
                }
            ],
        },
    }


def test_gemini_explainer_valid_grounded_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_payloads: list[dict[str, Any]] = []

    class _FakeResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "headline": "Critical Apple homograph phishing indicators",
                                            "narrative": "Signals ev_url_1 and ev_brand_1 indicate punycode homograph spoofing.",
                                            "cited_evidence_ids": ["ev_url_1", "ev_brand_1"],
                                            "attacker_intent_summary": "Hypothesized credential harvesting (not proof).",
                                            "recommended_actions": ["Do not enter Apple ID credentials."],
                                            "confidence_note": "High confidence (0.86); VirusTotal unavailable and no OCR supplied.",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            }

    def _fake_post(url: str, *, params: dict, json: dict, timeout: float) -> _FakeResp:
        captured_payloads.append(json)
        return _FakeResp()

    monkeypatch.setenv("GEMINI_API_KEY", "test-key-123")
    monkeypatch.setattr(httpx, "post", _fake_post)

    res = generate_gemini_explanation(**_sample_inputs())
    assert isinstance(res, GeminiExplanationResult)
    assert res.generation_mode == "gemini"
    assert res.cited_evidence_ids == ["ev_url_1", "ev_brand_1"]

    gen_cfg = captured_payloads[0]["generationConfig"]
    assert gen_cfg["responseMimeType"] == "application/json"
    assert set(gen_cfg["responseSchema"]["required"]) == {
        "headline",
        "narrative",
        "cited_evidence_ids",
        "attacker_intent_summary",
        "recommended_actions",
        "confidence_note",
    }


def test_hallucinated_evidence_id_triggers_deterministic_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _HallucinatingResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "headline": "Fake headline",
                                            "narrative": "Cites nonexistent ev_hallucinated_999.",
                                            "cited_evidence_ids": [
                                                "ev_url_1",
                                                "ev_hallucinated_999",
                                            ],
                                            "attacker_intent_summary": "Intent",
                                            "recommended_actions": ["Action"],
                                            "confidence_note": "Note",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            }

    monkeypatch.setenv("GEMINI_API_KEY", "test-key-123")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: _HallucinatingResp())

    res = generate_gemini_explanation(**_sample_inputs())
    assert res.generation_mode == "rule_fallback"
    assert set(res.cited_evidence_ids) == {"ev_url_1", "ev_brand_1"}
    assert "ev_hallucinated_999" not in res.cited_evidence_ids
    assert "Target URL -> Impersonated Brand: Apple" in res.narrative
    assert any("deterministic template fallback" in lim.lower() for lim in res.limitations)


def test_invalid_json_and_api_outage_trigger_fallback_and_limitations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    no_key_res = generate_gemini_explanation(**_sample_inputs())
    assert no_key_res.generation_mode == "rule_fallback"
    assert any("GEMINI_API_KEY is missing" in lim for lim in no_key_res.limitations)

    class _InvalidJsonResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {"candidates": [{"content": {"parts": [{"text": "{not valid json"}]}}]}

    monkeypatch.setenv("GEMINI_API_KEY", "test-key-123")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: _InvalidJsonResp())
    bad_json_res = generate_gemini_explanation(**_sample_inputs())
    assert bad_json_res.generation_mode == "rule_fallback"
    assert any("deterministic template fallback" in lim.lower() for lim in bad_json_res.limitations)

    def _outage_post(*args: Any, **kwargs: Any) -> Any:
        raise httpx.ConnectTimeout("simulated API outage")

    monkeypatch.setattr(httpx, "post", _outage_post)
    outage_res = generate_gemini_explanation(**_sample_inputs())
    assert outage_res.generation_mode == "rule_fallback"
    assert any("ConnectTimeout" in lim for lim in outage_res.limitations)
