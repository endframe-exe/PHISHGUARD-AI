"""Async VirusTotal v3 URL reputation adapter using httpx.

Never crashes local analysis on missing API key, timeouts, HTTP 429 rate
limits, or upstream errors. Returns an explicit status
(`available` | `rate_limited` | `unavailable`) alongside `limitations`
and optional `EvidenceItem` signals.
"""

from __future__ import annotations

import base64
import logging
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import httpx
from dotenv import load_dotenv

from app.schemas.threat import EvidenceItem

logger = logging.getLogger(__name__)

VT_API_BASE = "https://www.virustotal.com/api/v3"
VTStatus = Literal["available", "rate_limited", "unavailable"]


def _load_env() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    for candidate in (backend_dir / ".env", backend_dir.parent / ".env"):
        if candidate.is_file():
            load_dotenv(dotenv_path=candidate, override=False)


def encode_vt_url_id(url: str) -> str:
    """Compute VirusTotal v3 URL identifier (unpadded URL-safe base64)."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class VirusTotalResult:
    """Structured result from a VirusTotal v3 reputation lookup."""

    status: VTStatus
    stats: dict[str, int] = field(default_factory=dict)
    evidence: list[EvidenceItem] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


async def check_url_reputation(
    url: str,
    *,
    api_key: str | None = None,
    timeout_seconds: float = 5.0,
    client: httpx.AsyncClient | None = None,
) -> VirusTotalResult:
    """Query VirusTotal v3 URL reputation asynchronously with resilient fallbacks."""
    _load_env()
    resolved_key = (
        api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
    ).strip()

    if not resolved_key:
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                "VirusTotal reputation check skipped: VIRUSTOTAL_API_KEY is not configured."
            ],
        )

    url_id = encode_vt_url_id(url)
    endpoint = f"{VT_API_BASE}/urls/{url_id}"
    headers = {"x-apikey": resolved_key, "Accept": "application/json"}

    try:
        if client is not None:
            response = await client.get(endpoint, headers=headers, timeout=timeout_seconds)
        else:
            async with httpx.AsyncClient(timeout=timeout_seconds) as async_client:
                response = await async_client.get(endpoint, headers=headers)
    except httpx.TimeoutException:
        logger.warning("VirusTotal v3 lookup timed out for URL ID %s.", url_id)
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                "VirusTotal reputation lookup timed out; local static analysis remains unaffected."
            ],
        )
    except httpx.HTTPError as exc:
        logger.warning("VirusTotal v3 HTTP transport error (%s).", type(exc).__name__)
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                f"VirusTotal reputation lookup failed ({type(exc).__name__}); local static analysis remains unaffected."
            ],
        )

    if response.status_code == 429:
        return VirusTotalResult(
            status="rate_limited",
            limitations=[
                "VirusTotal API rate limit reached (HTTP 429); external reputation was not checked."
            ],
        )

    if response.status_code == 404:
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                "URL has no existing VirusTotal v3 scan record (HTTP 404); local static analysis remains unaffected."
            ],
        )

    if response.status_code != 200:
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                f"VirusTotal API returned HTTP {response.status_code}; external reputation unavailable."
            ],
        )

    try:
        payload: dict[str, Any] = response.json()
        raw_stats = payload["data"]["attributes"]["last_analysis_stats"]
        stats = {
            "malicious": int(raw_stats.get("malicious", 0)),
            "suspicious": int(raw_stats.get("suspicious", 0)),
            "harmless": int(raw_stats.get("harmless", 0)),
            "undetected": int(raw_stats.get("undetected", 0)),
        }
    except (KeyError, TypeError, ValueError):
        return VirusTotalResult(
            status="unavailable",
            limitations=[
                "VirusTotal response payload was malformed; external reputation unavailable."
            ],
        )

    evidence: list[EvidenceItem] = []
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    if malicious > 0 or suspicious > 0:
        total = sum(stats.values()) or 1
        weight = min(0.95, max(0.35, (malicious * 1.0 + suspicious * 0.5) / min(total, 15)))
        evidence.append(
            EvidenceItem(
                id=f"ev_{uuid.uuid4().hex[:12]}",
                source="virustotal",
                category="external_reputation_hit",
                detail=(
                    f"VirusTotal v3 vendor consensus flagged {malicious} malicious and "
                    f"{suspicious} suspicious detection(s) out of {total} engines. "
                    "Third-party vendor flags are indicators and should be corroborated."
                ),
                weight=round(weight, 3),
                indicator_only=True,
            )
        )

    return VirusTotalResult(
        status="available",
        stats=stats,
        evidence=evidence,
        limitations=[],
    )
