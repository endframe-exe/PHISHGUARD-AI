"""Pydantic schemas for passive OSINT enrichment observations and summaries."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.threat import EvidenceItem

OsintStatus = Literal["matched", "no_match", "unavailable", "error", "unknown"]


class OsintObservation(BaseModel):
    """Standardized passive OSINT observation with explicit status and limitations."""

    provider: str = Field(..., description="OSINT provider identifier (e.g., rdap, dns, crtsh, urlhaus, virustotal).")
    indicator: str = Field(..., description="Target domain or URL queried.")
    value: Any = Field(default=None, description="Structured observation payload.")
    source: str = Field(..., description="Normalized source identifier for provenance.")
    observation_timestamp: str = Field(..., description="UTC ISO-8601 observation timestamp.")
    status: OsintStatus = Field(..., description="Explicit lookup outcome status.")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Observation confidence between 0.0 and 1.0.")
    limitations: list[str] = Field(default_factory=list, description="Explicit caveats or failure reasons.")


class OsintEnrichmentSummary(BaseModel):
    """Aggregated passive OSINT enrichment output for a target URL/domain."""

    url: str | None = None
    domain: str | None = None
    observations: list[OsintObservation] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    enabled_providers: list[str] = Field(default_factory=list)
    cache_hits: int = 0
    overall_reputation_status: str = "not_checked"
