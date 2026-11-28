"""Pydantic schemas for Unified Threat Intelligence assessment and incidents."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.analysis import MAX_URL_LENGTH, UrlAnalysisResponse


class ConfidenceAssessment(BaseModel):
    """Categorical and numeric confidence score for a threat assessment."""

    level: Literal["low", "medium", "high"] = Field(
        ..., description="Categorical confidence level."
    )
    score: float = Field(
        ..., ge=0.0, le=1.0, description="Numeric confidence score between 0.0 and 1.0."
    )


class EvidenceItem(BaseModel):
    """Explainable threat signal item for PhishingDNAReport."""

    id: str = Field(..., description="Unique evidence identifier.")
    source: Literal["url", "message", "brand", "qr", "screenshot", "virustotal", "osint"] = Field(
        ..., description="Detection channel or intelligence source that produced this signal."
    )
    category: str = Field(..., description="Normalized signal category.")
    detail: str = Field(..., description="Explainable non-sensitive description of the signal.")
    weight: float = Field(
        ..., ge=0.0, le=1.0, description="Normalized signal weight between 0.0 and 1.0."
    )
    indicator_only: bool = Field(
        default=True,
        description="True when the signal is an analytical indicator rather than standalone proof.",
    )


class ThreatEvidenceItem(BaseModel):
    """Unified evidence item produced across URL, message, and correlation stages."""

    id: str = Field(..., description="Unique evidence identifier.")
    source: str = Field(..., description="Analyzer or correlator source name.")
    category: str = Field(..., description="Normalized signal category.")
    detail: str = Field(..., description="Explainable non-sensitive description of the signal.")
    weight: float = Field(
        ..., ge=0.0, le=1.0, description="Normalized signal weight between 0.0 and 1.0."
    )


class AttackerIntentHypothesis(BaseModel):
    """Analytical hypothesis of likely attacker objective backed by evidence IDs."""

    primary_objective: str = Field(
        ..., description="Inferred primary attacker objective category."
    )
    supporting_evidence_ids: list[str] = Field(
        default_factory=list,
        description="Evidence IDs supporting this hypothesis.",
    )
    label: Literal["hypothesis_not_proof"] = Field(
        default="hypothesis_not_proof",
        description="Explicit label distinguishing hypothesis from verified attribution.",
    )
    disclaimer: str = Field(
        ...,
        description="Transparent disclaimer noting inferential nature of the hypothesis.",
    )


class ThreatAssessment(BaseModel):
    """Unified risk, confidence, evidence, intent hypothesis, and limitations."""

    risk_score: int = Field(
        ..., ge=0, le=100, description="Aggregate static risk score from 0 to 100."
    )
    confidence: ConfidenceAssessment
    evidence: list[ThreatEvidenceItem] = Field(default_factory=list)
    attacker_intent: AttackerIntentHypothesis
    limitations: list[str] = Field(default_factory=list)


class AttackGraphNode(BaseModel):
    """Node in the lightweight attack-chain correlation graph."""

    id: str
    type: str
    label: str
    evidence_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackGraphEdge(BaseModel):
    """Directed edge linking attack-chain nodes with supporting evidence IDs."""

    id: str
    source: str
    target: str
    relation: str
    evidence_ids: list[str] = Field(default_factory=list)
    detail: str = ""


class AttackGraph(BaseModel):
    """Lightweight in-memory graph representation of correlated threat signals."""

    nodes: list[AttackGraphNode] = Field(default_factory=list)
    edges: list[AttackGraphEdge] = Field(default_factory=list)


class ThreatExplanation(BaseModel):
    """Structured narrative explanation grounded strictly in detected evidence."""

    headline: str
    narrative: str
    attacker_intent_hypothesis: str
    recommended_action: str
    confidence_note: str
    generation_mode: Literal["gemini", "rule_fallback"] = "rule_fallback"


class MessageSummary(BaseModel):
    """Sanitized message analysis summary without raw sensitive message content."""

    analyzed: bool = True
    urgency_detected: bool = False
    credential_request_detected: bool = False
    financial_request_detected: bool = False
    suspicious_phrase_count: int = 0
    embedded_url_count: int = 0
    model_prediction: Literal["phishing", "legitimate"] | None = None
    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    model_version: str | None = None


class InvestigateRequest(BaseModel):
    """Request payload for unified threat investigation."""

    url: str | None = Field(
        default=None,
        description="Optional HTTP or HTTPS URL to inspect.",
    )
    message: str | None = Field(
        default=None,
        description="Optional email, SMS, or chat message text (never persisted raw).",
    )
    visible_text: str | None = Field(
        default=None,
        description="Optional visible page text captured by browser extension (never persisted raw).",
    )
    qr_payload: str | None = Field(
        default=None,
        description="Optional decoded QR payload string.",
    )
    ocr_text: str | None = Field(
        default=None,
        description="Optional OCR-extracted screenshot text (never persisted raw).",
    )

    @field_validator("url", "message", "visible_text", "qr_payload", "ocr_text", mode="before")
    @classmethod
    def normalize_optional_strings(cls, value: Any) -> str | None:
        """Convert whitespace-only strings to None and enforce URL max length."""
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError("Field must be a string.")
        stripped = value.strip()
        return stripped if stripped else None

    @field_validator("url")
    @classmethod
    def validate_url_length(cls, value: str | None) -> str | None:
        if value is not None and len(value) > MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
            )
        return value

    @model_validator(mode="after")
    def require_at_least_one_input(self) -> InvestigateRequest:
        """Ensure at least one channel (url, message, visible_text, qr_payload, or ocr_text) is provided."""
        if not any((self.url, self.message, self.visible_text, self.qr_payload, self.ocr_text)):
            raise ValueError(
                "At least one of 'url', 'message', 'visible_text', 'qr_payload', or 'ocr_text' must be provided."
            )
        return self


class IncidentReport(BaseModel):
    """Full unified threat investigation report returned and persisted (sanitized)."""

    incident_id: str
    created_at: str
    submitted_url: str | None = None
    input_channels: list[str] = Field(default_factory=list)
    threat_assessment: ThreatAssessment
    attack_graph: AttackGraph
    explanation: ThreatExplanation
    url_analysis: UrlAnalysisResponse | None = None
    message_summary: MessageSummary | None = None
    persistence_backend: Literal["mysql", "memory_fallback"] = "mysql"


class PhishingDNAReport(BaseModel):
    """Unified Phishing DNA threat intelligence report."""

    incident_id: str = Field(..., description="Unique incident identifier.")
    executive_summary: str = Field(
        default="",
        description="Concise executive summary of the unified PhishingDNA investigation.",
    )
    risk_score: int = Field(
        ..., ge=0, le=100, description="Aggregate risk score from 0 to 100."
    )
    severity: Literal["low", "medium", "high", "critical"] = Field(
        ..., description="Categorical severity level derived from risk and signals."
    )
    confidence_score: float = Field(
        ..., ge=0.0, le=1.0, description="Numeric confidence score between 0.0 and 1.0."
    )
    confidence_level: Literal["low", "medium", "high"] = Field(
        ..., description="Categorical confidence level."
    )
    evidence_quality: Literal["low", "medium", "high"] = Field(
        default="low",
        description="Quality/corroboration tier of collected evidence.",
    )
    threat_classification: str = Field(
        ..., description="Overall threat classification label."
    )
    model_probabilities: dict[str, float | None] = Field(
        default_factory=dict,
        description="Raw ML classifier probabilities kept separate from risk_score and confidence.",
    )
    suspected_brand: str | None = Field(
        default=None, description="Suspected impersonated brand, if detected."
    )
    evidence: list[EvidenceItem] = Field(default_factory=list)
    attack_graph: AttackGraph = Field(
        default_factory=AttackGraph,
        description="Correlated attack graph with nodes and edges.",
    )
    attacker_intent: AttackerIntentHypothesis
    explanation: ThreatExplanation
    osint_findings: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Structured passive OSINT observations (RDAP, DNS, crt.sh, threat feeds).",
    )
    recommended_actions: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    source_provenance: list[str] = Field(
        default_factory=list,
        description="Analyzers and passive intelligence providers that contributed to this report.",
    )
    external_reputation_status: str = Field(
        default="not_checked",
        description="Status of optional external reputation lookups (e.g., VirusTotal).",
    )
