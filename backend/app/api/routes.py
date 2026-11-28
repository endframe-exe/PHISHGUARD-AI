"""API route definitions for PhishGuard AI."""

from __future__ import annotations

import io
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, File, Header, HTTPException, Query, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.db.seed_brands import BRAND_SEEDS
from app.schemas.analysis import UrlAnalysisResponse, UrlAnalyzeRequest
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    EvidenceItem,
    InvestigateRequest,
    PhishingDNAReport,
    ThreatExplanation,
)
from app.services.attack_chain import correlate_attack_chain
from app.services.brand_analyzer import analyze_brand
from app.services.gemini_explainer import generate_gemini_explanation
from app.services.message_analyzer import (
    _build_message_evidence,
    analyze_message,
    extract_message_features,
    to_threat_evidence_items,
)
from app.services.osint_enrichment import enrich_target_osint
from app.services.pdf_report import render_phishing_dna_pdf
from app.services.qr_scanner import (
    MAX_QR_IMAGE_BYTES,
    QrAnalysisResponse,
    QrDecodeError,
    QrImageTooLargeError,
    QrImageValidationError,
    analyze_qr_bytes,
    is_url_payload,
)
from app.services.risk_engine import compute_risk_assessment
from app.services.scan_repository import get_scan_repository
from app.services.screenshot_analyzer import (
    MAX_SCREENSHOT_BYTES,
    ScreenshotAnalysisResponse,
    ScreenshotTooLargeError,
    ScreenshotValidationError,
    analyze_screenshot_bytes,
)
from app.services.url_analyzer import UrlValidationError, analyze_url
from app.services.url_ml_scorer import score_url_ml, to_url_ml_evidence

router = APIRouter(prefix="/api", tags=["Analysis"])

_URL_SEVERITY_WEIGHTS: dict[str, float] = {
    "info": 0.12,
    "low": 0.28,
    "medium": 0.50,
    "high": 0.78,
}


class MessageAnalyzeRequest(BaseModel):
    """Request payload for standalone offline message analysis."""

    message: str = Field(..., min_length=1, description="Message text to analyze offline.")


def _run_message_analysis(message: str) -> dict[str, Any]:
    """Run offline message ML + rule analysis, falling back to rules if model missing."""
    try:
        return analyze_message(message)
    except FileNotFoundError:
        features = extract_message_features(message)
        return {
            "model_prediction": None,
            "model_confidence": None,
            "features": features.to_dict(),
            "evidence": _build_message_evidence(features),
            "model_version": "rule-fallback",
        }


@router.post(
    "/analyze/url",
    response_model=UrlAnalysisResponse,
    summary="Analyze a URL statically",
    description=(
        "Performs purely offline lexical, structural, brand, and ML-assisted analysis on an "
        "HTTP or HTTPS URL without making outbound network requests."
    ),
)
async def analyze_url_endpoint(payload: UrlAnalyzeRequest) -> UrlAnalysisResponse:
    """Validate and statically analyze a submitted HTTP/HTTPS URL."""
    try:
        return analyze_url(payload.url)
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=[
                {
                    "type": "value_error",
                    "loc": ["body", "url"],
                    "msg": str(exc),
                    "input": payload.url,
                }
            ],
        ) from exc


@router.post(
    "/analyze/message",
    summary="Analyze message text offline",
    description="Extracts embedded URLs, social-engineering cues, and ML score offline.",
)
async def analyze_message_endpoint(payload: MessageAnalyzeRequest) -> dict[str, Any]:
    """Run offline rule and TF-IDF message analysis."""
    return _run_message_analysis(payload.message)


@router.post(
    "/analyze/qr",
    response_model=QrAnalysisResponse,
    summary="Decode and statically analyze a QR code image",
)
async def analyze_qr_endpoint(file: Annotated[UploadFile, File()]) -> QrAnalysisResponse:
    """Decode and statically inspect an uploaded PNG/JPG QR code image."""
    raw_bytes = await file.read(MAX_QR_IMAGE_BYTES + 1)
    if len(raw_bytes) > MAX_QR_IMAGE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded image exceeds maximum allowed size of {MAX_QR_IMAGE_BYTES} bytes (5 MB).",
        )
    try:
        return analyze_qr_bytes(raw_bytes)
    except QrImageTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except (QrImageValidationError, QrDecodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post(
    "/analyze/screenshot",
    response_model=ScreenshotAnalysisResponse,
    summary="Inspect a screenshot via OCR and perceptual hash similarity",
)
async def analyze_screenshot_endpoint(
    file: Annotated[UploadFile, File()],
) -> ScreenshotAnalysisResponse:
    """Validate and statically analyze an uploaded PNG/JPG screenshot."""
    raw_bytes = await file.read(MAX_SCREENSHOT_BYTES + 1)
    if len(raw_bytes) > MAX_SCREENSHOT_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded screenshot exceeds maximum allowed size of {MAX_SCREENSHOT_BYTES} bytes (5 MB).",
        )
    try:
        return analyze_screenshot_bytes(raw_bytes)
    except ScreenshotTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ScreenshotValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post(
    "/investigate",
    response_model=PhishingDNAReport,
    summary="Run unified threat intelligence investigation",
    description=(
        "Accepts optional combined inputs (url, message, visible_text, qr_payload, ocr_text), "
        "runs all applicable analyzers, correlates the attack chain, persists sanitised records "
        "to MySQL, and returns a full PhishingDNAReport."
    ),
)
async def investigate_endpoint(
    payload: InvestigateRequest,
    x_user_id: str | None = Header(default=None, alias="X-User-Id"),
) -> PhishingDNAReport:
    """Run unified multi-channel Phishing DNA investigation."""
    url_analysis: UrlAnalysisResponse | None = None
    message_analysis: dict[str, Any] | None = None
    all_evidence: list[EvidenceItem] = []
    checked_channels: list[str] = []
    extra_limitations: list[str] = []
    model_probabilities: dict[str, float | None] = {}
    source_provenance: list[str] = []
    osint_observations_dump: list[dict[str, Any]] = []

    if payload.url is not None:
        try:
            url_analysis = analyze_url(payload.url, include_risk_scoring=False)
        except UrlValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=[
                    {
                        "type": "value_error",
                        "loc": ["body", "url"],
                        "msg": str(exc),
                        "input": payload.url,
                    }
                ],
            ) from exc

    if payload.message is not None:
        checked_channels.append("message")
        source_provenance.append("message_static_analyzer")
        message_analysis = _run_message_analysis(payload.message)
        if message_analysis.get("model_available"):
            source_provenance.append(
                f"message_ml:{message_analysis.get('model_version', 'v2')}"
            )
            model_probabilities["message_phishing_probability"] = message_analysis.get(
                "phishing_probability"
            )
        else:
            model_probabilities["message_phishing_probability"] = None
        all_evidence.extend(to_threat_evidence_items(message_analysis.get("evidence") or []))

        if message_analysis.get("model_available") is False:
            extra_limitations.append(
                "Offline message ML artifact unavailable; deterministic message heuristics were used."
            )
        elif (
            message_analysis.get("model_prediction") == "phishing"
            and isinstance(message_analysis.get("phishing_probability"), (int, float))
            and message_analysis["phishing_probability"] >= 0.65
        ):
            conf_val = float(message_analysis["phishing_probability"])
            all_evidence.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="message",
                    category="ml_phishing_classifier",
                    detail=(
                        f"Offline message ML classifier ({message_analysis.get('model_version', 'v2')}) "
                        f"scored message phishing probability at {conf_val:.2f} (supporting indicator only)."
                    ),
                    weight=min(0.45, 0.25 + (conf_val - 0.5) * 0.4),
                    indicator_only=True,
                )
            )

        if url_analysis is None:
            embedded = (message_analysis.get("features") or {}).get("embedded_urls") or []
            if embedded:
                try:
                    url_analysis = analyze_url(embedded[0], include_risk_scoring=False)
                except UrlValidationError:
                    url_analysis = None

    qr_evidence: list[EvidenceItem] = []
    if payload.qr_payload is not None:
        checked_channels.append("qr")
        qr_is_url = is_url_payload(payload.qr_payload)
        qr_ev = EvidenceItem(
            id=f"ev_{uuid.uuid4().hex[:12]}",
            source="qr",
            category="qr_url_payload" if qr_is_url else "qr_text_payload",
            detail="QR payload submitted for static correlation without fetching destination.",
            weight=0.20 if qr_is_url else 0.10,
            indicator_only=True,
        )
        qr_evidence.append(qr_ev)
        all_evidence.append(qr_ev)
        if qr_is_url and url_analysis is None:
            try:
                url_analysis = analyze_url(payload.qr_payload, include_risk_scoring=False)
            except UrlValidationError:
                pass

    ocr_evidence: list[EvidenceItem] = []
    if payload.ocr_text is not None:
        checked_channels.append("screenshot")
        ocr_feats = extract_message_features(payload.ocr_text)
        ocr_items = [
            EvidenceItem(
                id=ev.id,
                source="screenshot",
                category=f"ocr_{ev.category}",
                detail=ev.detail,
                weight=ev.weight,
                indicator_only=True,
            )
            for ev in to_threat_evidence_items(_build_message_evidence(ocr_feats))
        ]
        ocr_evidence.extend(ocr_items)
        all_evidence.extend(ocr_items)
        if url_analysis is None and ocr_feats.embedded_urls:
            try:
                url_analysis = analyze_url(ocr_feats.embedded_urls[0], include_risk_scoring=False)
            except UrlValidationError:
                pass

    effective_url = url_analysis.normalized_url if url_analysis else payload.url
    if url_analysis is not None:
        checked_channels.append("url")
        for ev in url_analysis.evidence:
            all_evidence.append(
                EvidenceItem(
                    id=ev.id,
                    source="url",
                    category=ev.type,
                    detail=ev.description,
                    weight=_URL_SEVERITY_WEIGHTS.get(ev.severity, 0.25),
                    indicator_only=True,
                )
            )
        if effective_url:
            source_provenance.append("url_static_analyzer")
            url_ml_pred = score_url_ml(effective_url)
            if url_ml_pred.available and url_ml_pred.phishing_probability is not None:
                source_provenance.append(f"url_ml:{url_ml_pred.model_version}")
                model_probabilities["url_phishing_probability"] = url_ml_pred.phishing_probability
                has_deterministic_url_or_brand = bool(url_analysis.evidence) or any(
                    ev.source in {"url", "brand", "message", "qr", "screenshot"}
                    for ev in all_evidence
                )
                if has_deterministic_url_or_brand:
                    all_evidence.extend(to_url_ml_evidence(url_ml_pred))
                elif url_ml_pred.phishing_probability >= 0.65:
                    extra_limitations.append(
                        f"Static URL ML classifier ({url_ml_pred.model_version}) estimated "
                        f"phishing_probability={url_ml_pred.phishing_probability:.2f} without "
                        "supporting deterministic indicators; kept separate from final risk score."
                    )
            elif url_ml_pred.error:
                extra_limitations.append(
                    f"URL ML classifier unavailable ({url_ml_pred.error}); deterministic static URL rules used."
                )

    combined_text = "\n".join(
        part for part in (payload.message, payload.visible_text, payload.ocr_text) if part
    )
    brand_evidence = analyze_brand(
        effective_url,
        extracted_text=combined_text or None,
    )
    if effective_url or combined_text:
        checked_channels.append("brand")
        source_provenance.append("brand_analyzer")
    all_evidence.extend(brand_evidence)

    # Passive OSINT enrichment (RDAP, DNS, crt.sh, URLhaus, VirusTotal, optional OpenPhish)
    external_reputation_status = "not_checked"
    osint_evidence_ids: list[str] = []
    osint_providers: list[str] = []
    if effective_url:
        osint_summary = await enrich_target_osint(effective_url)
        external_reputation_status = osint_summary.overall_reputation_status
        osint_providers = list(osint_summary.enabled_providers)
        osint_observations_dump = [obs.model_dump() for obs in osint_summary.observations]
        for prov in osint_providers:
            source_provenance.append(f"osint:{prov}")
        osint_evidence_ids = [ev.id for ev in osint_summary.evidence]
        all_evidence.extend(osint_summary.evidence)
        extra_limitations.extend(osint_summary.limitations)

    chain = correlate_attack_chain(
        url=effective_url,
        message=payload.message,
        visible_text=payload.visible_text,
        url_analysis=url_analysis,
        message_analysis=message_analysis,
        brand_evidence=brand_evidence,
        qr_evidence=qr_evidence,
        ocr_evidence=ocr_evidence,
        qr_text=payload.qr_payload,
        ocr_text=payload.ocr_text,
    )

    if osint_evidence_ids:
        nodes = chain.attack_graph.setdefault("nodes", [])
        edges = chain.attack_graph.setdefault("edges", [])
        anchor_node = next(
            (n for n in nodes if n.get("type") in {"domain", "url", "destination_url"}),
            nodes[0] if nodes else None,
        )
        if anchor_node is not None:
            osint_node_id = "node_osint_intelligence"
            nodes.append(
                {
                    "id": osint_node_id,
                    "type": "osint_intelligence",
                    "label": "Passive OSINT Threat & Registration Intelligence",
                    "evidence_ids": osint_evidence_ids,
                    "metadata": {"providers": osint_providers},
                }
            )
            edges.append(
                {
                    "id": f"edge_{uuid.uuid4().hex[:10]}",
                    "source": anchor_node["id"],
                    "target": osint_node_id,
                    "relation": "corroborated_by_osint",
                    "evidence_ids": osint_evidence_ids,
                }
            )

    # Include all remaining correlated evidence from attack_chain so graph IDs are 100% grounded
    existing_ids = {ev.id for ev in all_evidence}
    for ch_ev in chain.evidence:
        if ch_ev["id"] not in existing_ids:
            raw_src = ch_ev["source"]
            if "brand" in ch_ev["category"]:
                src_map = "brand"
            elif raw_src in {"message_static_analyzer", "visible_text_analyzer"}:
                src_map = "message"
            elif raw_src == "url_static_analyzer":
                src_map = "url"
            elif raw_src in {"url", "message", "brand", "qr", "screenshot", "virustotal"}:
                src_map = raw_src
            else:
                src_map = "brand" if "brand" in ch_ev["category"] else "message"
            all_evidence.append(
                EvidenceItem(
                    id=ch_ev["id"],
                    source=src_map,
                    category=ch_ev["category"],
                    detail=ch_ev["detail"],
                    weight=ch_ev["weight"],
                    indicator_only=True,
                )
            )
            existing_ids.add(ch_ev["id"])

    skipped_channels = [
        ch for ch in ("url", "message", "brand", "qr", "screenshot") if ch not in checked_channels
    ]
    risk_res = compute_risk_assessment(
        all_evidence,
        checked_channels=checked_channels,
        skipped_channels=skipped_channels,
        external_reputation_status=external_reputation_status,
        extra_limitations=extra_limitations,
    )

    intent_model = AttackerIntentHypothesis.model_validate(chain.attacker_intent)
    explanation_res = generate_gemini_explanation(
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence=all_evidence,
        attacker_intent=intent_model,
        limitations=risk_res.limitations,
        attack_graph=chain.attack_graph,
    )

    suspected_brand = chain.detected_brands[0] if chain.detected_brands else None
    if suspected_brand is None and brand_evidence:
        blob = " ".join(ev.detail for ev in brand_evidence)
        for seed in BRAND_SEEDS:
            if f"'{seed.name}'" in blob:
                suspected_brand = seed.name
                break

    classification = (
        "likely_phishing"
        if risk_res.risk_score >= 65
        else ("suspicious" if risk_res.risk_score >= 30 else "low_risk_or_benign")
    )

    source_provenance.append("attack_chain_correlator")
    source_provenance.append("risk_engine")
    source_provenance.append(f"explainer:{explanation_res.generation_mode}")

    executive_summary = (
        f"{explanation_res.headline} "
        f"(Risk {risk_res.risk_score}/100 [{risk_res.severity}], "
        f"Confidence {risk_res.confidence_level} [{risk_res.confidence_score:.2f}], "
        f"Evidence quality: {risk_res.evidence_quality})."
    )

    report = PhishingDNAReport(
        incident_id=f"inc_{uuid.uuid4().hex[:16]}",
        executive_summary=executive_summary,
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence_quality=risk_res.evidence_quality,
        threat_classification=classification,
        model_probabilities=model_probabilities,
        suspected_brand=suspected_brand,
        evidence=all_evidence,
        attack_graph=AttackGraph.model_validate(chain.attack_graph),
        attacker_intent=intent_model,
        explanation=ThreatExplanation(
            headline=explanation_res.headline,
            narrative=explanation_res.narrative,
            attacker_intent_hypothesis=explanation_res.attacker_intent_summary,
            recommended_action=" ".join(explanation_res.recommended_actions),
            confidence_note=explanation_res.confidence_note,
            generation_mode=explanation_res.generation_mode,
        ),
        osint_findings=osint_observations_dump,
        recommended_actions=explanation_res.recommended_actions,
        limitations=explanation_res.limitations,
        source_provenance=list(dict.fromkeys(source_provenance)),
        external_reputation_status=external_reputation_status,
    )

    source_channel = "extension" if (payload.visible_text and x_user_id) else "api"
    get_scan_repository().save_investigation(
        report=report,
        user_id=x_user_id,
        source_channel=source_channel,
        raw_inputs={
            "url": effective_url,
            "message": payload.message,
            "visible_text": payload.visible_text,
            "qr_payload": payload.qr_payload,
            "ocr_text": payload.ocr_text,
        },
        url_features=url_analysis.features.model_dump() if url_analysis else None,
        message_features=(message_analysis.get("features") if message_analysis else None),
        model_prediction=(message_analysis.get("model_prediction") if message_analysis else None),
        model_confidence=(message_analysis.get("model_confidence") if message_analysis else None),
        model_version=(message_analysis.get("model_version") if message_analysis else None),
    )

    return report


@router.get(
    "/incidents/{incident_id}",
    response_model=PhishingDNAReport,
    summary="Fetch a saved PhishingDNAReport by incident ID",
)
async def get_incident_endpoint(incident_id: str) -> PhishingDNAReport:
    """Retrieve a saved PhishingDNAReport for extension deep links."""
    report = get_scan_repository().get_report_by_incident_id(incident_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return report


@router.get(
    "/history",
    summary="List saved scan history",
)
async def list_history_endpoint(
    x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    limit: int = Query(default=25, ge=1, le=100),
) -> dict[str, Any]:
    """Return recent scan history (filtered by X-User-Id if provided)."""
    items = get_scan_repository().list_history(user_id=x_user_id, limit=limit)
    return {"items": items, "count": len(items)}


@router.delete(
    "/history/{scan_id}",
    summary="Delete a saved scan record",
)
async def delete_history_endpoint(
    scan_id: str,
    x_user_id: str | None = Header(default=None, alias="X-User-Id"),
) -> dict[str, Any]:
    """Delete a guest temporary scan or authenticated user's own scan record."""
    outcome = get_scan_repository().delete_scan(scan_id, user_id=x_user_id)
    if outcome == "not_found":
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    if outcome == "forbidden":
        raise HTTPException(
            status_code=403,
            detail="Not authorized to delete another user's scan record.",
        )
    return {"deleted": True, "scan_id": scan_id}


@router.get(
    "/dashboard/summary",
    summary="Get dashboard scan summary metrics",
)
async def dashboard_summary_endpoint() -> dict[str, Any]:
    """Compute total scans, threats detected, risk distribution, and recent activity."""
    return get_scan_repository().get_dashboard_summary()


@router.get(
    "/reports/{incident_id}/pdf",
    summary="Download PDF Phishing DNA report",
)
async def download_report_pdf_endpoint(incident_id: str) -> StreamingResponse:
    """Generate and stream a downloadable PDF Phishing DNA report."""
    report = get_scan_repository().get_report_by_incident_id(incident_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    pdf_bytes = render_phishing_dna_pdf(report)
    safe_id = "".join(ch for ch in incident_id if ch.isalnum() or ch in ("_", "-")) or "report"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_id}_phishing_dna.pdf"'
        },
    )
