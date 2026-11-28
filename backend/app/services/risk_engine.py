"""Deterministic, LLM-independent risk and confidence scoring engine.

Computes `risk_score` (0-100), `severity` (low|medium|high|critical),
`confidence_score` (0.0-1.0), `confidence_level` (low|medium|high), and
transparent `limitations` from collected `EvidenceItem` signals.

Design invariants:
  1. 100% independent of Gemini / external LLMs.
  2. ML classifier scores act ONLY as supporting weighted signals, never the sole decision-maker.
  3. Risk score and confidence are computed separately (e.g., 1 uncorroborated signal
     yields low confidence even if its risk score is elevated).
  4. Limitations are automatically populated for skipped channels and failed/missing
     external reputation checks.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

SeverityLevel = Literal["low", "medium", "high", "critical"]
ConfidenceLevel = Literal["low", "medium", "high"]

_ML_CATEGORIES = frozenset(
    {
        "ml_phishing_classifier",
        "url_ml_classifier",
        "ml_classifier",
    }
)
MAX_SINGLE_ML_WEIGHT = 0.45
MAX_ML_ONLY_RISK_SCORE = 45


@dataclass(frozen=True)
class RiskAssessmentResult:
    """Deterministic output of the risk & confidence engine."""

    risk_score: int
    severity: SeverityLevel
    confidence_score: float
    confidence_level: ConfidenceLevel
    evidence_quality: ConfidenceLevel = "low"
    limitations: list[str] = field(default_factory=list)


def _normalize_item(item: Any) -> tuple[str, str, float]:
    """Extract (source, category, weight) from a Pydantic model or dict."""
    if hasattr(item, "model_dump"):
        data = item.model_dump()
    elif isinstance(item, dict):
        data = item
    else:
        raise TypeError("Evidence item must be a Pydantic model or dict.")

    source = str(data.get("source") or "unknown").strip().lower()
    category = str(data.get("category") or data.get("type") or "unknown").strip().lower()
    weight = float(data.get("weight", 0.0))
    weight = max(0.0, min(1.0, weight))
    return source, category, weight


def _is_ml_signal(category: str) -> bool:
    return category in _ML_CATEGORIES or category.startswith("ml_")


def compute_risk_assessment(
    evidence: Sequence[Any],
    *,
    checked_channels: Sequence[str] | None = None,
    skipped_channels: Sequence[str] | None = None,
    external_reputation_status: str = "not_checked",
    extra_limitations: Sequence[str] | None = None,
) -> RiskAssessmentResult:
    """Compute deterministic risk, severity, confidence, and limitations from evidence."""
    raw_normalized = [_normalize_item(ev) for ev in evidence]

    # Prevent double-counting: keep highest weight per unique (source, category) pair.
    dedup_map: dict[tuple[str, str], float] = {}
    for src, cat, w in raw_normalized:
        key = (src, cat)
        if key not in dedup_map or w > dedup_map[key]:
            dedup_map[key] = w
    normalized = [(src, cat, w) for (src, cat), w in dedup_map.items()]

    limitations: list[str] = [
        "Risk and confidence scores are computed deterministically from static and local indicators without LLM involvement."
    ]

    non_ml_items = [(s, c, w) for (s, c, w) in normalized if not _is_ml_signal(c)]
    ml_items = [(s, c, min(MAX_SINGLE_ML_WEIGHT, w)) for (s, c, w) in normalized if _is_ml_signal(c)]
    effective_items = non_ml_items + ml_items

    ml_only = bool(ml_items) and not bool(non_ml_items)

    # 1. Deterministic Risk Score (0-100)
    if not effective_items:
        risk_score = 0
    else:
        survival = 1.0
        for _, _, w in effective_items:
            survival *= 1.0 - min(0.85, w * 0.72)
        base_score = (1.0 - survival) * 100.0

        distinct_non_ml_sources = {s for s, _, _ in non_ml_items}
        corroboration_bonus = 0.0
        if len(distinct_non_ml_sources) >= 3:
            corroboration_bonus = 12.0
        elif len(distinct_non_ml_sources) == 2:
            corroboration_bonus = 6.0

        raw_score = base_score + corroboration_bonus
        if ml_only:
            raw_score = min(float(MAX_ML_ONLY_RISK_SCORE), raw_score)
        risk_score = round(max(1.0, min(99.0, raw_score)))

    if risk_score >= 80:
        severity: SeverityLevel = "critical"
    elif risk_score >= 55:
        severity = "high"
    elif risk_score >= 30:
        severity = "medium"
    else:
        severity = "low"

    # 2. Separate Confidence Score (0.0-1.0) & Level (low|medium|high)
    observed_sources = {s for s, _, _ in normalized}
    active_channels = list(checked_channels) if checked_channels is not None else sorted(observed_sources)

    if not normalized:
        conf_score = round(min(0.60, 0.25 + 0.12 * len(active_channels)), 2)
    elif len(normalized) == 1:
        # Single uncorroborated signal is ALWAYS low confidence, even if its weight is high.
        _, _, single_w = effective_items[0]
        conf_score = round(min(0.42, 0.20 + 0.20 * single_w), 2)
    elif ml_only:
        conf_score = round(min(0.42, 0.25 + 0.15 * max(w for _, _, w in ml_items)), 2)
    else:
        distinct_sources_count = len(observed_sources)
        distinct_cats_count = len({c for _, c, _ in normalized})
        avg_weight = sum(w for _, _, w in effective_items) / len(effective_items)
        max_weight = max(w for _, _, w in effective_items)

        conf_raw = (
            0.22
            + 0.16 * min(3, distinct_sources_count)
            + 0.06 * min(4, distinct_cats_count)
            + 0.18 * avg_weight
            + 0.14 * max_weight
        )
        # Single-source evidence cannot reach high confidence without cross-channel corroboration.
        if distinct_sources_count == 1:
            conf_raw = min(0.66, conf_raw)
        conf_score = round(max(0.0, min(0.96, conf_raw)), 2)

    if conf_score >= 0.72:
        confidence_level: ConfidenceLevel = "high"
    elif conf_score >= 0.45:
        confidence_level = "medium"
    else:
        confidence_level = "low"

    # 3. Automatic Limitations for skipped channels, single/ML-only signals, and external checks
    if len(normalized) == 1:
        limitations.append(
            "Assessment is based on a single uncorroborated indicator; confidence remains low."
        )
    if ml_only:
        limitations.append(
            "ML classifier output was treated as a supporting signal only and capped because no corroborating static indicators were present."
        )

    for channel in skipped_channels or ():
        ch = str(channel).strip()
        if ch:
            limitations.append(
                f"Channel '{ch}' was skipped or not provided; signals from this modality were not evaluated."
            )

    ext_status = (external_reputation_status or "not_checked").strip().lower()
    if ext_status == "rate_limited":
        limitations.append(
            "External reputation check (VirusTotal) was rate-limited; external consensus was not included."
        )
    elif ext_status == "unavailable":
        limitations.append(
            "External reputation check (VirusTotal) was unavailable; assessment relies on local analysis only."
        )
    elif ext_status == "not_checked":
        limitations.append(
            "External reputation check (VirusTotal) was not performed; assessment relies on local analysis only."
        )

    for note in extra_limitations or ():
        if note and note not in limitations:
            limitations.append(note)

    distinct_non_ml = {s for s, _, _ in non_ml_items}
    if len(distinct_non_ml) >= 3 or (
        len(distinct_non_ml) >= 2 and any(w >= 0.7 for _, _, w in non_ml_items)
    ):
        evidence_quality: ConfidenceLevel = "high"
    elif len(distinct_non_ml) >= 2 or (len(non_ml_items) >= 2 and not ml_only):
        evidence_quality = "medium"
    else:
        evidence_quality = "low"

    return RiskAssessmentResult(
        risk_score=risk_score,
        severity=severity,
        confidence_score=conf_score,
        confidence_level=confidence_level,
        evidence_quality=evidence_quality,
        limitations=limitations,
    )
