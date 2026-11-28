"""Pydantic schemas for PhishGuard AI analysis and threat intelligence endpoints."""

from app.schemas.analysis import (
    MAX_URL_LENGTH,
    EvidenceItem,
    UrlAnalysisResponse,
    UrlAnalyzeRequest,
    UrlFeatures,
)
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    AttackGraphEdge,
    AttackGraphNode,
    ConfidenceAssessment,
    IncidentReport,
    InvestigateRequest,
    MessageSummary,
    PhishingDNAReport,
    ThreatAssessment,
    ThreatEvidenceItem,
    ThreatExplanation,
)
from app.schemas.threat import (
    EvidenceItem as ThreatEvidenceItemV2,
)

__all__ = [
    "MAX_URL_LENGTH",
    "AttackGraph",
    "AttackGraphEdge",
    "AttackGraphNode",
    "AttackerIntentHypothesis",
    "ConfidenceAssessment",
    "EvidenceItem",
    "IncidentReport",
    "InvestigateRequest",
    "MessageSummary",
    "PhishingDNAReport",
    "ThreatAssessment",
    "ThreatEvidenceItem",
    "ThreatEvidenceItemV2",
    "ThreatExplanation",
    "UrlAnalysisResponse",
    "UrlAnalyzeRequest",
    "UrlFeatures",
]
