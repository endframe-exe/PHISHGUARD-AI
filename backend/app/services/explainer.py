"""Explainable threat narrative generator using Gemini API with rule-based fallback.

Generates structured JSON explanations grounded strictly in observed static
evidence, confidence metrics, attacker-intent hypotheses, and limitations.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
REQUIRED_EXPLANATION_KEYS = (
    "headline",
    "narrative",
    "attacker_intent_hypothesis",
    "recommended_action",
    "confidence_note",
)


def _load_env_files() -> None:
    """Load .env files from backend/ or repository root without overriding env vars."""
    backend_dir = Path(__file__).resolve().parents[2]
    repo_root = backend_dir.parent
    for candidate in (backend_dir / ".env", repo_root / ".env"):
        if candidate.is_file():
            load_dotenv(dotenv_path=candidate, override=False)


def _as_dict(assessment: Any) -> dict[str, Any]:
    if hasattr(assessment, "model_dump"):
        return assessment.model_dump()
    if isinstance(assessment, dict):
        return assessment
    raise TypeError("assessment must be a ThreatAssessment or dict.")


def _rule_based_explanation(assessment: dict[str, Any]) -> dict[str, str]:
    """Build a deterministic, evidence-grounded explanation without external APIs."""
    risk_score = int(assessment.get("risk_score", 0))
    confidence = assessment.get("confidence") or {}
    conf_level = str(confidence.get("level", "low"))
    conf_score = float(confidence.get("score", 0.0))
    evidence = list(assessment.get("evidence") or [])
    intent = assessment.get("attacker_intent") or {}
    objective = str(intent.get("primary_objective", "undetermined_or_benign"))
    supporting_ids = list(intent.get("supporting_evidence_ids") or [])
    disclaimer = str(
        intent.get(
            "disclaimer",
            "Hypothesis inferred from static indicators; not verified attribution.",
        )
    )
    limitations = list(assessment.get("limitations") or [])

    categories = [str(ev.get("category", "")) for ev in evidence]
    has_brand = any("brand" in c for c in categories)
    has_urgency = any("urgency" in c for c in categories)
    has_cred = any("credential" in c for c in categories)
    has_fin = any("financial" in c for c in categories)

    if not evidence:
        headline = f"No static threat indicators detected (risk score {risk_score}/100)"
        narrative = (
            "Static offline inspection of the submitted inputs produced no phishing, "
            "brand impersonation, urgency, or structural URL anomalies."
        )
        recommended_action = (
            "Continue practicing standard verification hygiene: confirm unexpected senders "
            "and domains independently before entering credentials or authorizing payments."
        )
    else:
        if risk_score >= 70:
            severity_label = "High-risk"
        elif risk_score >= 40:
            severity_label = "Elevated-risk"
        else:
            severity_label = "Low-risk"

        top_cues = ", ".join(dict.fromkeys(c.replace("_", " ") for c in categories[:3]))
        headline = (
            f"{severity_label} threat signals detected ({risk_score}/100): {top_cues}"
        )

        evidence_summary = " ".join(
            f"[{ev.get('id')}] ({ev.get('source')}/{ev.get('category')}): {ev.get('detail')}"
            for ev in evidence[:6]
        )
        extra_note = (
            f" ({len(evidence) - 6} additional indicator(s) omitted from summary.)"
            if len(evidence) > 6
            else ""
        )
        narrative = (
            f"Observed {len(evidence)} static indicator(s) yielding an aggregate risk score "
            f"of {risk_score}/100. {evidence_summary}{extra_note}"
        )

        actions: list[str] = []
        if has_cred or has_brand:
            actions.append(
                "Do not enter passwords, OTP codes, or account details on the submitted link; navigate to the service using a trusted bookmark instead."
            )
        if has_fin:
            actions.append(
                "Do not initiate wire transfers, gift card purchases, or invoice payments without out-of-band verification."
            )
        if has_urgency:
            actions.append(
                "Treat urgent deadlines or account-suspension warnings as potential social-engineering pressure and verify through official support channels."
            )
        if not actions:
            actions.append(
                "Inspect the registered domain and verify sender authenticity out of band before interacting."
            )
        recommended_action = " ".join(actions)

    if supporting_ids:
        intent_text = (
            f"Primary hypothesized objective: {objective.replace('_', ' ')} "
            f"(supported by {', '.join(supporting_ids[:8])}). {disclaimer}"
        )
    else:
        intent_text = (
            f"Primary hypothesized objective: {objective.replace('_', ' ')}. {disclaimer}"
        )

    limitation_summary = (
        " Key limitations: " + " ".join(limitations[:3]) if limitations else ""
    )
    confidence_note = (
        f"Assessment confidence is {conf_level} ({conf_score:.2f}/1.00) based on "
        f"{len(evidence)} observed static indicator(s).{limitation_summary}"
    )

    return {
        "headline": headline,
        "narrative": narrative,
        "attacker_intent_hypothesis": intent_text,
        "recommended_action": recommended_action,
        "confidence_note": confidence_note,
        "generation_mode": "rule_fallback",
    }


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


def _build_gemini_payload(
    assessment: dict[str, Any], attack_graph: dict[str, Any] | None
) -> dict[str, Any]:
    graph_summary = {
        "nodes": [
            {"id": n.get("id"), "type": n.get("type"), "label": n.get("label")}
            for n in (attack_graph or {}).get("nodes", [])
        ],
        "edges": [
            {
                "source": e.get("source"),
                "relation": e.get("relation"),
                "target": e.get("target"),
                "evidence_ids": e.get("evidence_ids", []),
            }
            for e in (attack_graph or {}).get("edges", [])
        ],
    }

    grounded_context = {
        "risk_score": assessment.get("risk_score"),
        "confidence": assessment.get("confidence"),
        "evidence": assessment.get("evidence", []),
        "attacker_intent": assessment.get("attacker_intent"),
        "limitations": assessment.get("limitations", []),
        "attack_graph_summary": graph_summary,
    }

    prompt = (
        "You are a defensive cybersecurity threat intelligence analyst.\n"
        "Generate a concise, structured explanation grounded ONLY in the JSON evidence provided below.\n"
        "Rules:\n"
        "1. Reference only observed evidence IDs, categories, scores, and limitations present in the input.\n"
        "2. Do NOT invent DNS/WHOIS/TLS observations, external reputation facts, or unstated attacker identities.\n"
        "3. Preserve the inferential disclaimer when summarizing attacker_intent_hypothesis.\n"
        "4. Return a JSON object with exact string fields: headline, narrative, "
        "attacker_intent_hypothesis, recommended_action, confidence_note.\n\n"
        f"EVIDENCE_CONTEXT:\n{json.dumps(grounded_context, ensure_ascii=True)}"
    )

    return {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "responseSchema": {
                "type": "OBJECT",
                "properties": {
                    "headline": {"type": "STRING"},
                    "narrative": {"type": "STRING"},
                    "attacker_intent_hypothesis": {"type": "STRING"},
                    "recommended_action": {"type": "STRING"},
                    "confidence_note": {"type": "STRING"},
                },
                "required": list(REQUIRED_EXPLANATION_KEYS),
            },
        },
    }


def generate_threat_explanation(
    assessment: Any,
    attack_graph: dict[str, Any] | None = None,
    *,
    api_key: str | None = None,
    model: str | None = None,
    timeout_seconds: float = 10.0,
) -> dict[str, str]:
    """Generate a structured explanation using Gemini, falling back to rules on failure."""
    _load_env_files()
    assessment_dict = _as_dict(assessment)

    resolved_key = (
        api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")
    ).strip()
    if not resolved_key:
        return _rule_based_explanation(assessment_dict)

    resolved_model = (
        model if model is not None else os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    ).strip() or DEFAULT_GEMINI_MODEL

    endpoint = f"{GEMINI_API_BASE}/{resolved_model}:generateContent"
    payload = _build_gemini_payload(assessment_dict, attack_graph)

    try:
        response = httpx.post(
            endpoint,
            params={"key": resolved_key},
            json=payload,
            timeout=timeout_seconds,
        )
        response.raise_for_status()
        body = response.json()
        candidates = body.get("candidates") or []
        parts = candidates[0]["content"]["parts"]
        raw_text = "".join(str(part.get("text", "")) for part in parts)
        parsed = json.loads(_strip_json_fences(raw_text))

        if not isinstance(parsed, dict):
            raise TypeError("Gemini explanation response is not a JSON object.")

        normalized: dict[str, str] = {}
        for key in REQUIRED_EXPLANATION_KEYS:
            value = parsed.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Gemini explanation missing non-empty field '{key}'.")
            normalized[key] = value.strip()

        normalized["generation_mode"] = "gemini"
        return normalized
    except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError) as exc:
        logger.warning(
            "Gemini explanation unavailable (%s); using rule-based fallback.",
            type(exc).__name__,
        )
        return _rule_based_explanation(assessment_dict)
