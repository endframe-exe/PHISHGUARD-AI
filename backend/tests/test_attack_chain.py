"""Unit tests for multi-channel attack chain correlation in app/services/attack_chain.py."""

from __future__ import annotations

from app.schemas.threat import AttackerIntentHypothesis, AttackGraph, EvidenceItem
from app.services.attack_chain import correlate_attack_chain


def test_attack_chain_correlates_all_channels_into_directed_stage_graph() -> None:
    brand_ev = [
        EvidenceItem(
            id="ev_brand_sbi",
            source="brand",
            category="brand_subdomain_spoofing",
            detail="Hostname embeds SBI token outside official domains.",
            weight=0.78,
            indicator_only=True,
        )
    ]
    qr_ev = [
        EvidenceItem(
            id="ev_qr_url",
            source="qr",
            category="qr_decoded_url",
            detail="QR code decoded to sbi-login.evil.xyz.",
            weight=0.55,
            indicator_only=True,
        )
    ]
    ocr_ev = [
        EvidenceItem(
            id="ev_ocr_form",
            source="screenshot",
            category="ocr_lure",
            detail="Screenshot OCR detected SBI KYC prompt.",
            weight=0.60,
            indicator_only=True,
        )
    ]

    result = correlate_attack_chain(
        url="https://sbi-login.evil.xyz/auth",
        message="Urgent: Your SBI account is suspended. Verify your password immediately.",
        brand_evidence=brand_ev,
        qr_evidence=qr_ev,
        ocr_evidence=ocr_ev,
        ocr_text="State Bank of India - Enter password immediately",
    )

    graph = AttackGraph.model_validate(result.attack_graph)
    node_ids = {n.id for n in graph.nodes}
    relations = {e.relation for e in graph.edges}

    assert {"channel_message", "channel_url", "channel_qr", "channel_ocr"}.issubset(node_ids)
    assert "signal_urgency" in node_ids
    assert "signal_credential_lure" in node_ids
    assert "intent_hypothesis" in node_ids
    assert "recommended_action" in node_ids

    assert "exploits_brand_trust" in relations
    assert "directs_to_suspicious_url" in relations
    assert "hosts_target_lure" in relations
    assert "supports_hypothesis" in relations
    assert "recommends_action" in relations
    assert "decodes_to" in relations

    intent = AttackerIntentHypothesis.model_validate(result.attacker_intent)
    assert intent.primary_objective == "credential_harvesting"
    assert intent.label == "hypothesis_not_proof"
    assert "hypothesis" in intent.disclaimer.lower()
    assert len(intent.supporting_evidence_ids) >= 3


def test_attacker_intent_otp_capture_and_trust_exploitation() -> None:
    otp_res = correlate_attack_chain(
        url="https://hdfc-kyc-check.xyz/verify",
        message="Urgent: Enter your OTP and verification code immediately to avoid block.",
    )
    otp_intent = AttackerIntentHypothesis.model_validate(otp_res.attacker_intent)
    assert otp_intent.primary_objective == "otp_capture"
    assert otp_intent.label == "hypothesis_not_proof"

    trust_res = correlate_attack_chain(
        url="https://paypal-support-portal.xyz/notice",
        message="Important PayPal account notice regarding your recent profile update.",
    )
    trust_intent = AttackerIntentHypothesis.model_validate(trust_res.attacker_intent)
    assert trust_intent.primary_objective == "trust_exploitation"
    assert trust_intent.label == "hypothesis_not_proof"


def test_attacker_intent_financial_fraud() -> None:
    fin_res = correlate_attack_chain(
        url="https://vendor-billing-portal.xyz/invoice",
        message="Final notice: overdue invoice must be paid via wire transfer today.",
    )
    fin_intent = AttackerIntentHypothesis.model_validate(fin_res.attacker_intent)
    assert fin_intent.primary_objective == "financial_or_payment_fraud"
    assert fin_intent.label == "hypothesis_not_proof"
