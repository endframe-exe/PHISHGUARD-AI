"""Downloadable PDF Phishing DNA report generator using fpdf2."""

from __future__ import annotations

from fpdf import FPDF

from app.schemas.threat import PhishingDNAReport


def _safe_latin1(text: str) -> str:
    """Sanitise Unicode strings for standard FPDF Helvetica core fonts."""
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _write_block(pdf: FPDF, height: float, text: str) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, height, _safe_latin1(text))


def render_phishing_dna_pdf(report: PhishingDNAReport) -> bytes:
    """Render a PhishingDNAReport into a structured PDF byte buffer."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    _write_block(pdf, 10, "PhishGuard AI - Phishing DNA Report")

    pdf.set_font("Helvetica", "", 10)
    _write_block(pdf, 6, f"Incident ID: {report.incident_id}")
    _write_block(
        pdf,
        6,
        f"Risk Score: {report.risk_score}/100 ({report.severity.upper()}) | "
        f"Confidence: {report.confidence_level.upper()} ({report.confidence_score:.2f}) | "
        f"Evidence Quality: {report.evidence_quality.upper()}",
    )
    _write_block(
        pdf,
        6,
        f"Classification: {report.threat_classification} | "
        f"Suspected Brand: {report.suspected_brand or 'None'}",
    )
    if report.model_probabilities:
        prob_str = ", ".join(
            f"{k}={v:.2f}" if isinstance(v, (int, float)) else f"{k}=unavailable"
            for k, v in report.model_probabilities.items()
        )
        _write_block(pdf, 6, f"ML Probabilities (supporting only): {prob_str}")
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, "Executive Summary")
    pdf.set_font("Helvetica", "B", 10)
    _write_block(pdf, 6, report.executive_summary or report.explanation.headline)
    pdf.set_font("Helvetica", "", 10)
    _write_block(pdf, 6, report.explanation.narrative)
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, "Attacker Intent Hypothesis")
    pdf.set_font("Helvetica", "", 10)
    _write_block(
        pdf,
        6,
        f"Primary Objective: {report.attacker_intent.primary_objective} "
        f"[{report.attacker_intent.label}]\n"
        f"Disclaimer: {report.attacker_intent.disclaimer}",
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, f"Observed Evidence ({len(report.evidence)})")
    pdf.set_font("Helvetica", "", 9)
    if not report.evidence:
        _write_block(pdf, 5, "No suspicious static indicators were observed.")
    else:
        for ev in report.evidence:
            _write_block(
                pdf,
                5,
                f"- [{ev.id}] ({ev.source}/{ev.category}, weight={ev.weight:.2f}): {ev.detail}",
            )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, "Attack Graph Summary")
    pdf.set_font("Helvetica", "", 9)
    _write_block(
        pdf,
        5,
        f"Nodes: {len(report.attack_graph.nodes)} | Edges: {len(report.attack_graph.edges)}",
    )
    pdf.ln(3)

    if report.osint_findings:
        pdf.set_font("Helvetica", "B", 12)
        _write_block(pdf, 8, f"Passive OSINT Findings ({len(report.osint_findings)})")
        pdf.set_font("Helvetica", "", 9)
        for obs in report.osint_findings:
            _write_block(
                pdf,
                5,
                f"- {obs.get('provider')}: status={obs.get('status')} | indicator={obs.get('indicator')}",
            )
        pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, "Recommended Actions")
    pdf.set_font("Helvetica", "", 10)
    for action in report.recommended_actions:
        _write_block(pdf, 5, f"- {action}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, 8, "Assessment Limitations")
    pdf.set_font("Helvetica", "", 9)
    for lim in report.limitations:
        _write_block(pdf, 5, f"- {lim}")

    if report.source_provenance:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        _write_block(pdf, 8, "Source Provenance")
        pdf.set_font("Helvetica", "", 9)
        _write_block(pdf, 5, ", ".join(report.source_provenance))

    return bytes(pdf.output())
