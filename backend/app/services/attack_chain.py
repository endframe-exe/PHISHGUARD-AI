"""Lightweight in-memory attack-chain correlation engine (plain dataclasses/dicts).

Correlates static URL signals, message cues, and browser visible-text signals
into unified weighted evidence, an attack graph (nodes/edges), risk & confidence
scores, and an evidence-backed attacker-intent hypothesis without external graph
databases or network calls.
"""

from __future__ import annotations

import re
import urllib.parse
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from app.schemas.analysis import UrlAnalysisResponse
from app.services.message_analyzer import (
    CREDENTIAL_REQUEST_PATTERNS,
    FINANCIAL_REQUEST_PATTERNS,
    SUSPICIOUS_PHRASE_PATTERNS,
    URGENCY_PATTERNS,
    extract_urls,
)
from app.services.url_analyzer import extract_domain_structure

CORRELATOR_SOURCE = "attack_chain_correlator"
VISIBLE_TEXT_SOURCE = "visible_text_analyzer"

# Extended urgency patterns for visible webpage text and cross-channel lures.
EXTENDED_URGENCY_PATTERNS: tuple[re.Pattern[str], ...] = URGENCY_PATTERNS + (
    re.compile(r"\baction\s+required\b", re.IGNORECASE),
    re.compile(r"\btime[- ]sensitive\b", re.IGNORECASE),
    re.compile(r"\bimmediate\s+(?:action|verification|attention|response)\b", re.IGNORECASE),
    re.compile(r"\b(?:account|access)\s+will\s+be\s+(?:suspended|closed|locked|terminated)\b", re.IGNORECASE),
    re.compile(r"\brespond\s+within\b", re.IGNORECASE),
)

VISIBLE_CREDENTIAL_FORM_PATTERNS: tuple[re.Pattern[str], ...] = CREDENTIAL_REQUEST_PATTERNS + (
    re.compile(r"\b(?:sign\s+in|log\s+in)\s+(?:to\s+)?(?:your\s+)?account\b", re.IGNORECASE),
    re.compile(r"\b(?:confirm|enter|update)\s+(?:your\s+)?(?:card|credit\s+card|cvv|billing)\b", re.IGNORECASE),
    re.compile(r"\b(?:password|passcode|otp)\b", re.IGNORECASE),
)

# Brand catalog: canonical brand -> (official registered domains, detection aliases)
BRAND_CATALOG: dict[str, tuple[frozenset[str], tuple[str, ...]]] = {
    "PayPal": (frozenset({"paypal.com", "paypalobjects.com"}), ("paypal", "pay-pal")),
    "Microsoft": (
        frozenset({"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "azure.com"}),
        ("microsoft", "office 365", "office365", "onedrive", "outlook", "sharepoint"),
    ),
    "Apple": (frozenset({"apple.com", "icloud.com"}), ("apple id", "appleid", "icloud", "apple")),
    "Google": (
        frozenset({"google.com", "gmail.com", "googleapis.com", "youtube.com"}),
        ("google", "gmail", "google workspace", "google drive"),
    ),
    "Amazon": (
        frozenset({"amazon.com", "amazon.co.uk", "amazon.in", "aws.amazon.com"}),
        ("amazon", "amazon prime", "aws"),
    ),
    "Netflix": (frozenset({"netflix.com"}), ("netflix",)),
    "Chase": (frozenset({"chase.com", "jpmorganchase.com"}), ("chase bank", "jpmorgan", "chase")),
    "Bank of America": (frozenset({"bankofamerica.com"}), ("bank of america", "bofa")),
    "Wells Fargo": (frozenset({"wellsfargo.com"}), ("wells fargo", "wellsfargo")),
    "Meta": (
        frozenset({"facebook.com", "meta.com", "instagram.com", "whatsapp.com"}),
        ("facebook", "instagram", "whatsapp", "meta security"),
    ),
    "LinkedIn": (frozenset({"linkedin.com"}), ("linkedin",)),
    "DocuSign": (frozenset({"docusign.com", "docusign.net"}), ("docusign",)),
    "Dropbox": (frozenset({"dropbox.com"}), ("dropbox",)),
    "Coinbase": (frozenset({"coinbase.com"}), ("coinbase",)),
    "Binance": (frozenset({"binance.com", "binance.us"}), ("binance",)),
    "FedEx": (frozenset({"fedex.com"}), ("fedex",)),
    "UPS": (frozenset({"ups.com"}), ("ups delivery", "ups package", "united parcel service")),
    "USPS": (frozenset({"usps.com"}), ("usps", "postal service")),
    "DHL": (frozenset({"dhl.com"}), ("dhl",)),
    "GitHub": (frozenset({"github.com"}), ("github",)),
    "Okta": (frozenset({"okta.com"}), ("okta",)),
    "Stripe": (frozenset({"stripe.com"}), ("stripe",)),
    "Slack": (frozenset({"slack.com"}), ("slack",)),
    "Zoom": (frozenset({"zoom.us", "zoom.com"}), ("zoom",)),
}

# Common homoglyph / confusable character folding for lookalike domain detection.
_CONFUSABLE_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "ӏ": "l",
        "у": "y",
        "к": "k",
        "м": "m",
        "т": "t",
        "н": "h",
        "в": "b",
        "ԁ": "d",
        "ɡ": "g",
        "ո": "n",
    }
)

_SEVERITY_WEIGHTS: dict[str, float] = {
    "info": 0.12,
    "low": 0.25,
    "medium": 0.48,
    "high": 0.72,
    "critical": 0.90,
}

_URL_CATEGORY_WEIGHTS: dict[str, float] = {
    "ip_hostname": 0.55,
    "idn_punycode": 0.68,
    "suspicious_tld": 0.42,
    "high_entropy": 0.35,
    "excessive_subdomains": 0.40,
    "unencrypted_scheme": 0.15,
}

_INTENT_DISCLAIMER = (
    "Analytical hypothesis inferred from static lexical, structural, and cross-channel "
    "indicators. This is not verified attacker attribution or definitive proof of malicious intent."
)


@dataclass
class AttackNode:
    """Plain dataclass representing a node in the attack graph."""

    id: str
    type: str
    label: str
    evidence_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AttackEdge:
    """Plain dataclass representing a directed edge in the attack graph."""

    id: str
    source: str
    target: str
    relation: str
    evidence_ids: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AttackChainResult:
    """Structured correlation output consumable by ThreatAssessment and IncidentReport."""

    risk_score: int
    confidence: dict[str, Any]
    evidence: list[dict[str, Any]]
    attacker_intent: dict[str, Any]
    attack_graph: dict[str, Any]
    limitations: list[str]
    detected_brands: list[str]
    urgency_signals: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _new_ev_id() -> str:
    return f"ev_{uuid.uuid4().hex[:12]}"


def _new_edge_id() -> str:
    return f"edge_{uuid.uuid4().hex[:10]}"


def _slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _normalize_confusables(text: str) -> str:
    folded = text.lower().translate(_CONFUSABLE_MAP)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded


def _extract_host_and_domain(
    raw_url: str | None, url_analysis: UrlAnalysisResponse | dict[str, Any] | None
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (ascii_host, unicode_host, registered_domain, path) safely offline."""
    if url_analysis is not None:
        if isinstance(url_analysis, UrlAnalysisResponse):
            return (
                url_analysis.features.ascii_hostname,
                url_analysis.features.unicode_hostname,
                url_analysis.features.registered_domain,
                urllib.parse.urlsplit(url_analysis.normalized_url).path,
            )
        features = url_analysis.get("features") or {}
        norm_url = url_analysis.get("normalized_url") or raw_url or ""
        return (
            features.get("ascii_hostname") or url_analysis.get("hostname"),
            features.get("unicode_hostname") or url_analysis.get("hostname"),
            features.get("registered_domain"),
            urllib.parse.urlsplit(norm_url).path,
        )

    if not raw_url:
        return None, None, None, None

    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None, None, None, None

    host = (parsed.hostname or "").lower()
    if not host:
        return None, None, None, None

    try:
        unicode_host = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        unicode_host = host

    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) or ":" in host
    structure = extract_domain_structure(host, is_ip=is_ip)
    return host, unicode_host, structure.registered_domain, parsed.path


def detect_brands_in_text(text: str | None) -> list[str]:
    """Detect referenced brand names in message or visible page text."""
    if not text or not text.strip():
        return []
    lowered = text.lower()
    found: list[str] = []
    for brand, (_, aliases) in BRAND_CATALOG.items():
        for alias in aliases:
            pattern = rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])"
            if re.search(pattern, lowered):
                found.append(brand)
                break
    return found


def detect_url_brand_impersonation(
    raw_url: str | None, url_analysis: UrlAnalysisResponse | dict[str, Any] | None = None
) -> list[dict[str, str]]:
    """Detect brand impersonation or lookalike tokens in URL hostname/path."""
    ascii_host, unicode_host, registered_domain, path = _extract_host_and_domain(
        raw_url, url_analysis
    )
    if not ascii_host:
        return []

    findings: list[dict[str, str]] = []
    host_variants = [ascii_host]
    if unicode_host and unicode_host != ascii_host:
        host_variants.append(unicode_host)
    folded_variants = [_normalize_confusables(v) for v in host_variants]
    path_lower = (path or "").lower()

    for brand, (official_domains, aliases) in BRAND_CATALOG.items():
        reg = (registered_domain or "").lower()
        is_official = reg in official_domains
        if is_official:
            continue

        compact_aliases = tuple(a.replace(" ", "") for a in aliases if len(a.replace(" ", "")) >= 4)
        matched_via: str | None = None

        for variant in host_variants:
            for token in compact_aliases:
                if token in variant:
                    matched_via = "hostname_brand_token"
                    break
            if matched_via:
                break

        if not matched_via:
            for folded in folded_variants:
                for token in compact_aliases:
                    if token in folded:
                        matched_via = "homoglyph_lookalike"
                        break
                if matched_via:
                    break

        if not matched_via and path_lower:
            for token in compact_aliases:
                if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", path_lower):
                    matched_via = "path_brand_token"
                    break

        if matched_via:
            findings.append(
                {
                    "brand": brand,
                    "match_type": matched_via,
                    "registered_domain": registered_domain or ascii_host,
                }
            )

    return findings


def detect_urgency_cues(text: str | None) -> list[str]:
    """Detect urgency indicator categories (without returning sensitive context)."""
    if not text or not text.strip():
        return []
    matched_categories: list[str] = []
    for idx, pattern in enumerate(EXTENDED_URGENCY_PATTERNS):
        if pattern.search(text):
            matched_categories.append(f"urgency_pattern_{idx + 1}")
    return matched_categories


def _add_node(
    nodes: dict[str, AttackNode],
    node_id: str,
    node_type: str,
    label: str,
    evidence_ids: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> AttackNode:
    if node_id not in nodes:
        nodes[node_id] = AttackNode(
            id=node_id,
            type=node_type,
            label=label,
            evidence_ids=list(evidence_ids or []),
            metadata=dict(metadata or {}),
        )
    else:
        existing = nodes[node_id]
        for ev_id in evidence_ids or []:
            if ev_id not in existing.evidence_ids:
                existing.evidence_ids.append(ev_id)
        if metadata:
            existing.metadata.update(metadata)
    return nodes[node_id]


def _add_edge(
    edges: list[AttackEdge],
    source: str,
    target: str,
    relation: str,
    evidence_ids: list[str],
    detail: str,
) -> None:
    edges.append(
        AttackEdge(
            id=_new_edge_id(),
            source=source,
            target=target,
            relation=relation,
            evidence_ids=list(dict.fromkeys(evidence_ids)),
            detail=detail,
        )
    )


_OTP_ONLY_RE = re.compile(
    r"\b(?:otp|one-time\s+password|verification\s+code|security\s+code|2fa\s+code|mfa\s+code|upi\s+pin)\b",
    re.IGNORECASE,
)
_PASSWORD_LOGIN_RE = re.compile(
    r"\b(?:password|passcode|login\s+credentials?|sign\s+in|log\s+in|credit\s+card|cvv)\b",
    re.IGNORECASE,
)


def correlate_attack_chain(
    *,
    url: str | None = None,
    message: str | None = None,
    visible_text: str | None = None,
    url_analysis: UrlAnalysisResponse | dict[str, Any] | None = None,
    message_analysis: dict[str, Any] | None = None,
    brand_evidence: Sequence[Any] | None = None,
    qr_evidence: Sequence[Any] | None = None,
    ocr_evidence: Sequence[Any] | None = None,
    qr_text: str | None = None,
    ocr_text: str | None = None,
) -> AttackChainResult:
    """Correlate URL, message, visible_text, brand, QR, and OCR signals into an attack graph & intent hypothesis."""
    evidence: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    limitations: list[str] = []

    nodes: dict[str, AttackNode] = {}
    edges: list[AttackEdge] = []

    has_url = bool(url and url.strip())
    has_message = bool(message and message.strip())
    has_visible = bool(visible_text and visible_text.strip())
    has_qr = bool((qr_text and qr_text.strip()) or qr_evidence)
    has_ocr = bool((ocr_text and ocr_text.strip()) or ocr_evidence)

    # Also consider embedded URLs extracted from message or QR text if no explicit URL was passed.
    effective_url = url.strip() if has_url else None
    if not effective_url and has_message:
        embedded = extract_urls(message or "")
        if embedded:
            effective_url = embedded[0]
    if not effective_url and qr_text:
        qr_urls = extract_urls(qr_text)
        if qr_urls:
            effective_url = qr_urls[0]

    ascii_host, unicode_host, registered_domain, _ = _extract_host_and_domain(
        effective_url, url_analysis
    )

    if has_message:
        _add_node(nodes, "channel_message", "channel", "Submitted Message")
    if has_visible:
        _add_node(nodes, "channel_visible_text", "channel", "Page Visible Text")
    if has_qr:
        _add_node(nodes, "channel_qr", "channel", "QR Code Payload")
    if has_ocr:
        _add_node(nodes, "channel_ocr", "channel", "OCR Extracted Text")
    if effective_url:
        host_label = unicode_host or ascii_host or "Submitted URL"
        _add_node(
            nodes,
            "channel_url",
            "infrastructure",
            f"Target URL ({host_label})",
            metadata={"registered_domain": registered_domain},
        )

    def _append_evidence(
        *,
        ev_id: str | None,
        source: str,
        category: str,
        detail: str,
        weight: float,
    ) -> str:
        eid = ev_id if ev_id and ev_id not in seen_ids else _new_ev_id()
        seen_ids.add(eid)
        evidence.append(
            {
                "id": eid,
                "source": source,
                "category": category,
                "detail": detail,
                "weight": round(max(0.0, min(1.0, weight)), 3),
            }
        )
        return eid

    url_ev_ids: list[str] = []
    msg_urgency_ids: list[str] = []
    msg_cred_ids: list[str] = []
    msg_fin_ids: list[str] = []
    msg_lure_ids: list[str] = []
    msg_embed_ids: list[str] = []

    # 1. Ingest URL analyzer evidence if available.
    if url_analysis is not None:
        raw_url_ev = (
            url_analysis.evidence
            if isinstance(url_analysis, UrlAnalysisResponse)
            else url_analysis.get("evidence", [])
        )
        for item in raw_url_ev:
            item_dict = item.model_dump() if hasattr(item, "model_dump") else dict(item)
            cat = str(item_dict.get("type") or "url_signal")
            sev = str(item_dict.get("severity") or "low")
            weight = _URL_CATEGORY_WEIGHTS.get(cat, _SEVERITY_WEIGHTS.get(sev, 0.25))
            eid = _append_evidence(
                ev_id=item_dict.get("id"),
                source=str(item_dict.get("source") or "url_static_analyzer"),
                category=cat,
                detail=str(item_dict.get("description") or item_dict.get("title") or cat),
                weight=weight,
            )
            url_ev_ids.append(eid)
            anom_node_id = f"signal_url_{_slugify(cat)}"
            _add_node(
                nodes,
                anom_node_id,
                "signal",
                str(item_dict.get("title") or cat),
                evidence_ids=[eid],
                metadata={"category": cat, "weight": weight},
            )
            _add_edge(
                edges,
                "channel_url",
                anom_node_id,
                "exhibits_url_anomaly",
                [eid],
                f"URL exhibits {cat} signal.",
            )

    # 2. Ingest message analyzer evidence (or run lightweight rules if standalone).
    if message_analysis is not None:
        for item in message_analysis.get("evidence", []):
            cat = str(item.get("type") or "message_signal")
            sev = str(item.get("severity") or "low")
            weight = _SEVERITY_WEIGHTS.get(sev, 0.25)
            eid = _append_evidence(
                ev_id=item.get("id"),
                source=str(item.get("source") or "message_static_analyzer"),
                category=cat,
                detail=str(item.get("description") or item.get("title") or cat),
                weight=weight,
            )
            if cat == "urgency_language":
                msg_urgency_ids.append(eid)
            elif cat == "credential_request":
                msg_cred_ids.append(eid)
            elif cat == "financial_request":
                msg_fin_ids.append(eid)
            elif cat == "embedded_urls":
                msg_embed_ids.append(eid)
            else:
                msg_lure_ids.append(eid)

        if (
            message_analysis.get("model_prediction") == "phishing"
            and isinstance(message_analysis.get("model_confidence"), (int, float))
            and message_analysis["model_confidence"] >= 0.65
        ):
            conf_val = float(message_analysis["model_confidence"])
            eid = _append_evidence(
                ev_id=None,
                source="message_static_analyzer",
                category="ml_phishing_classifier",
                detail=(
                    f"Offline TF-IDF message classifier scored message as phishing "
                    f"(confidence {conf_val:.2f})."
                ),
                weight=min(0.75, 0.35 + (conf_val - 0.5)),
            )
            msg_lure_ids.append(eid)
    elif has_message:
        # Standalone fallback when caller passes message directly to attack_chain.py.
        msg_text = message or ""
        if detect_urgency_cues(msg_text):
            eid = _append_evidence(
                ev_id=None,
                source=CORRELATOR_SOURCE,
                category="urgency_language",
                detail="Urgency or time-pressure phrasing detected in submitted message.",
                weight=0.48,
            )
            msg_urgency_ids.append(eid)
        if any(p.search(msg_text) for p in CREDENTIAL_REQUEST_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source=CORRELATOR_SOURCE,
                category="credential_request",
                detail="Credential or one-time verification code request detected in message.",
                weight=0.72,
            )
            msg_cred_ids.append(eid)
        if any(p.search(msg_text) for p in FINANCIAL_REQUEST_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source=CORRELATOR_SOURCE,
                category="financial_request",
                detail="Financial transfer or payment request cues detected in message.",
                weight=0.52,
            )
            msg_fin_ids.append(eid)
        if any(p.search(msg_text) for p in SUSPICIOUS_PHRASE_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source=CORRELATOR_SOURCE,
                category="suspicious_phrases",
                detail="Social-engineering account alert or verification lure phrasing detected in message.",
                weight=0.45,
            )
            msg_lure_ids.append(eid)

    # Wire message evidence into graph nodes/edges.
    if has_message and effective_url:
        link_ids = msg_embed_ids or msg_lure_ids or msg_urgency_ids
        _add_edge(
            edges,
            "channel_message",
            "channel_url",
            "directs_to",
            link_ids,
            "Message references or directs recipient to target URL.",
        )

    if msg_urgency_ids:
        _add_node(nodes, "signal_urgency", "tactic", "Urgency / Time Pressure", msg_urgency_ids)
        _add_edge(
            edges,
            "channel_message",
            "signal_urgency",
            "exhibits_urgency",
            msg_urgency_ids,
            "Message uses urgency cues to pressure rapid action.",
        )

    if msg_cred_ids:
        _add_node(
            nodes, "signal_credential_lure", "lure", "Credential / OTP Request", msg_cred_ids
        )
        _add_edge(
            edges,
            "channel_message",
            "signal_credential_lure",
            "requests_credentials",
            msg_cred_ids,
            "Message requests sensitive login credentials or verification codes.",
        )

    if msg_fin_ids:
        _add_node(nodes, "signal_financial_lure", "lure", "Financial / Payment Lure", msg_fin_ids)
        _add_edge(
            edges,
            "channel_message",
            "signal_financial_lure",
            "requests_payment",
            msg_fin_ids,
            "Message contains payment, wire transfer, or gift card cues.",
        )

    if msg_lure_ids:
        _add_node(nodes, "signal_social_lure", "lure", "Social-Engineering Lure", msg_lure_ids)
        _add_edge(
            edges,
            "channel_message",
            "signal_social_lure",
            "uses_lure_phrasing",
            msg_lure_ids,
            "Message contains social-engineering alert or verification phrasing.",
        )

    # 3. Visible text (browser page) urgency and lure detection.
    vis_urgency_ids: list[str] = []
    vis_cred_ids: list[str] = []
    vis_fin_ids: list[str] = []
    if has_visible:
        vis_text = visible_text or ""
        if detect_urgency_cues(vis_text):
            eid = _append_evidence(
                ev_id=None,
                source=VISIBLE_TEXT_SOURCE,
                category="visible_text_urgency",
                detail="Urgency or account-suspension pressure cues observed in visible page text.",
                weight=0.45,
            )
            vis_urgency_ids.append(eid)
            _add_node(nodes, "signal_urgency", "tactic", "Urgency / Time Pressure", [eid])
            _add_edge(
                edges,
                "channel_visible_text",
                "signal_urgency",
                "exhibits_urgency",
                [eid],
                "Visible webpage content pressures the user with urgent language.",
            )
        if any(p.search(vis_text) for p in VISIBLE_CREDENTIAL_FORM_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source=VISIBLE_TEXT_SOURCE,
                category="visible_text_credential_prompt",
                detail="Visible page text contains sign-in, password, OTP, or card-entry prompts.",
                weight=0.60,
            )
            vis_cred_ids.append(eid)
            _add_node(
                nodes, "signal_credential_lure", "lure", "Credential / OTP Request", [eid]
            )
            _add_edge(
                edges,
                "channel_visible_text",
                "signal_credential_lure",
                "prompts_for_credentials",
                [eid],
                "Visible page content prompts for authentication or secret input.",
            )
        if any(p.search(vis_text) for p in FINANCIAL_REQUEST_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source=VISIBLE_TEXT_SOURCE,
                category="visible_text_financial_prompt",
                detail="Visible page text contains payment, invoice, or transfer request terms.",
                weight=0.50,
            )
            vis_fin_ids.append(eid)
            _add_node(
                nodes, "signal_financial_lure", "lure", "Financial / Payment Lure", [eid]
            )
            _add_edge(
                edges,
                "channel_visible_text",
                "signal_financial_lure",
                "prompts_for_payment",
                [eid],
                "Visible page content requests financial payment or transfer.",
            )

        if effective_url:
            _add_edge(
                edges,
                "channel_url",
                "channel_visible_text",
                "renders_content",
                vis_urgency_ids + vis_cred_ids + vis_fin_ids,
                "Submitted URL corresponds to captured visible page text.",
            )

    # 4. Brand impersonation detection across URL, message, and visible text.
    detected_brands: list[str] = []
    brand_ev_ids: list[str] = []

    url_brand_hits = detect_url_brand_impersonation(effective_url, url_analysis)
    msg_brands = detect_brands_in_text(message)
    vis_brands = detect_brands_in_text(visible_text)

    for hit in url_brand_hits:
        brand = hit["brand"]
        if brand not in detected_brands:
            detected_brands.append(brand)
        weight = 0.85 if hit["match_type"] == "homoglyph_lookalike" else 0.78
        eid = _append_evidence(
            ev_id=None,
            source=CORRELATOR_SOURCE,
            category="brand_impersonation",
            detail=(
                f"URL exhibits potential {brand} brand impersonation ({hit['match_type']}) "
                f"on non-official domain '{hit['registered_domain']}'."
            ),
            weight=weight,
        )
        brand_ev_ids.append(eid)
        b_node = f"brand_{_slugify(brand)}"
        _add_node(nodes, b_node, "brand_target", f"Impersonated Brand: {brand}", [eid])
        _add_edge(
            edges,
            "channel_url",
            b_node,
            "spoofs_brand",
            [eid],
            f"URL domain/path references {brand} outside official domains.",
        )

    # Cross-channel brand mismatch: message or visible_text claims Brand X while URL is non-official.
    for channel_name, channel_node_id, text_brands in (
        ("message", "channel_message", msg_brands),
        ("visible_text", "channel_visible_text", vis_brands),
    ):
        for brand in text_brands:
            official_domains, _ = BRAND_CATALOG[brand]
            reg = (registered_domain or "").lower()
            if effective_url and reg and reg not in official_domains:
                if brand not in detected_brands:
                    detected_brands.append(brand)
                eid = _append_evidence(
                    ev_id=None,
                    source=CORRELATOR_SOURCE,
                    category="brand_impersonation_mismatch",
                    detail=(
                        f"{channel_name.replace('_', ' ').title()} references '{brand}' "
                        f"while target domain '{reg}' is not an official {brand} domain."
                    ),
                    weight=0.80,
                )
                brand_ev_ids.append(eid)
                b_node = f"brand_{_slugify(brand)}"
                _add_node(
                    nodes, b_node, "brand_target", f"Impersonated Brand: {brand}", [eid]
                )
                _add_edge(
                    edges,
                    channel_node_id,
                    b_node,
                    "claims_brand_identity",
                    [eid],
                    f"{channel_name} invokes {brand} identity despite mismatched domain '{reg}'.",
                )

    # 4b. Ingest optional external brand, QR, and OCR evidence items.
    qr_ev_ids: list[str] = []
    ocr_ev_ids: list[str] = []

    for ext_item in brand_evidence or ():
        item_dict = ext_item.model_dump() if hasattr(ext_item, "model_dump") else dict(ext_item)
        eid = _append_evidence(
            ev_id=item_dict.get("id"),
            source=str(item_dict.get("source") or "brand"),
            category=str(item_dict.get("category") or "brand_similarity"),
            detail=str(item_dict.get("detail") or ""),
            weight=float(item_dict.get("weight", 0.72)),
        )
        brand_ev_ids.append(eid)
        b_node = "brand_similarity_signal"
        _add_node(nodes, b_node, "brand_target", "Brand Impersonation / Similarity", [eid])
        if "channel_url" in nodes:
            _add_edge(edges, "channel_url", b_node, "exhibits_brand_similarity", [eid], "URL domain exhibits brand similarity indicator.")

    for ext_item in qr_evidence or ():
        item_dict = ext_item.model_dump() if hasattr(ext_item, "model_dump") else dict(ext_item)
        eid = _append_evidence(
            ev_id=item_dict.get("id"),
            source=str(item_dict.get("source") or "qr"),
            category=str(item_dict.get("category") or "qr_payload"),
            detail=str(item_dict.get("detail") or ""),
            weight=float(item_dict.get("weight", 0.50)),
        )
        qr_ev_ids.append(eid)
        _add_node(nodes, "channel_qr", "channel", "QR Code Payload", [eid])
        if "channel_url" in nodes:
            _add_edge(edges, "channel_qr", "channel_url", "decodes_to", [eid], "QR code payload decodes to target URL.")

    for ext_item in ocr_evidence or ():
        item_dict = ext_item.model_dump() if hasattr(ext_item, "model_dump") else dict(ext_item)
        eid = _append_evidence(
            ev_id=item_dict.get("id"),
            source=str(item_dict.get("source") or "screenshot"),
            category=str(item_dict.get("category") or "ocr_lure"),
            detail=str(item_dict.get("detail") or ""),
            weight=float(item_dict.get("weight", 0.55)),
        )
        ocr_ev_ids.append(eid)
        _add_node(nodes, "channel_ocr", "channel", "OCR Extracted Text", [eid])

    if ocr_text and ocr_text.strip():
        if detect_urgency_cues(ocr_text):
            eid = _append_evidence(
                ev_id=None,
                source="screenshot",
                category="ocr_urgency",
                detail="Urgency language detected in OCR-extracted screenshot text.",
                weight=0.48,
            )
            ocr_ev_ids.append(eid)
            _add_node(nodes, "signal_urgency", "tactic", "Urgency / Time Pressure", [eid])
            _add_edge(edges, "channel_ocr", "signal_urgency", "exhibits_urgency", [eid], "OCR text exhibits urgency pressure.")
        if any(p.search(ocr_text) for p in VISIBLE_CREDENTIAL_FORM_PATTERNS):
            eid = _append_evidence(
                ev_id=None,
                source="screenshot",
                category="ocr_credential_prompt",
                detail="Credential or OTP prompt detected in OCR-extracted screenshot text.",
                weight=0.62,
            )
            vis_cred_ids.append(eid)
            _add_node(nodes, "signal_credential_lure", "lure", "Credential / OTP Request", [eid])
            _add_edge(edges, "channel_ocr", "signal_credential_lure", "prompts_for_credentials", [eid], "OCR text prompts for credentials or OTP.")

    # 5. Cross-channel urgency + deceptive URL correlation bonus.
    has_urgency = bool(msg_urgency_ids or vis_urgency_ids or ocr_ev_ids)
    has_cred = bool(msg_cred_ids or vis_cred_ids)
    has_fin = bool(msg_fin_ids or vis_fin_ids)
    has_brand_impersonation = bool(brand_ev_ids)

    combined_text_for_otp = " ".join(part for part in (message, visible_text, ocr_text) if part)
    is_otp_focused = bool(_OTP_ONLY_RE.search(combined_text_for_otp)) and not bool(
        _PASSWORD_LOGIN_RE.search(combined_text_for_otp)
    )

    if has_urgency and (has_brand_impersonation or len(url_ev_ids) >= 1):
        combo_ids = (msg_urgency_ids + vis_urgency_ids + brand_ev_ids + url_ev_ids)[:6]
        corr_id = _append_evidence(
            ev_id=None,
            source=CORRELATOR_SOURCE,
            category="correlated_attack_chain",
            detail=(
                "Correlated social-engineering chain: urgency pressure paired with "
                f"{'brand impersonation' if has_brand_impersonation else 'suspicious URL indicators'}."
            ),
            weight=0.65,
        )
        _add_node(
            nodes,
            "signal_attack_chain",
            "correlation",
            "Correlated Phishing Chain",
            [corr_id],
        )
        if "signal_urgency" in nodes:
            _add_edge(
                edges,
                "signal_urgency",
                "signal_attack_chain",
                "correlates_with",
                [corr_id] + combo_ids[:2],
                "Urgency tactics reinforce deceptive infrastructure or brand lure.",
            )

    # 6. Determine attacker-intent hypothesis and connect stages -> intent -> recommended action.
    if has_cred and is_otp_focused:
        primary_objective = "otp_capture"
        supporting_ids = (
            msg_cred_ids + vis_cred_ids + brand_ev_ids + msg_urgency_ids + vis_urgency_ids + url_ev_ids + qr_ev_ids + ocr_ev_ids
        )
    elif has_cred and (has_brand_impersonation or has_urgency or url_ev_ids or qr_ev_ids or ocr_ev_ids):
        primary_objective = "credential_harvesting"
        supporting_ids = (
            msg_cred_ids + vis_cred_ids + brand_ev_ids + msg_urgency_ids + vis_urgency_ids + url_ev_ids + qr_ev_ids + ocr_ev_ids
        )
    elif has_fin and (has_urgency or has_brand_impersonation or url_ev_ids or qr_ev_ids):
        primary_objective = "financial_or_payment_fraud"
        supporting_ids = (
            msg_fin_ids + vis_fin_ids + brand_ev_ids + msg_urgency_ids + vis_urgency_ids + url_ev_ids + qr_ev_ids
        )
    elif has_brand_impersonation:
        primary_objective = "trust_exploitation"
        supporting_ids = brand_ev_ids + msg_urgency_ids + vis_urgency_ids + msg_lure_ids + url_ev_ids + qr_ev_ids + ocr_ev_ids
    elif has_cred:
        primary_objective = "credential_harvesting"
        supporting_ids = msg_cred_ids + vis_cred_ids + msg_urgency_ids + vis_urgency_ids
    elif has_fin:
        primary_objective = "financial_or_payment_fraud"
        supporting_ids = msg_fin_ids + vis_fin_ids + msg_urgency_ids + vis_urgency_ids
    elif has_urgency or msg_lure_ids or len(url_ev_ids) >= 2:
        primary_objective = "trust_exploitation"
        supporting_ids = [ev["id"] for ev in evidence]
    elif evidence:
        primary_objective = "low_confidence_suspicious_signal"
        supporting_ids = [ev["id"] for ev in evidence]
    else:
        primary_objective = "undetermined_or_benign"
        supporting_ids = []

    supporting_ids = list(dict.fromkeys(supporting_ids))
    if not supporting_ids and evidence:
        supporting_ids = [ev["id"] for ev in evidence]

    # Connect stage-to-stage progression: Social Engineering -> Brand Impersonation -> URL -> Lure
    brand_node_ids = [nid for nid, n in nodes.items() if n.type == "brand_target"]
    lure_node_ids = [nid for nid, n in nodes.items() if n.type == "lure"]
    if "signal_urgency" in nodes and brand_node_ids:
        _add_edge(
            edges,
            "signal_urgency",
            brand_node_ids[0],
            "exploits_brand_trust",
            nodes["signal_urgency"].evidence_ids + nodes[brand_node_ids[0]].evidence_ids,
            "Social-engineering urgency leverages brand impersonation.",
        )
    if brand_node_ids and "channel_url" in nodes:
        _add_edge(
            edges,
            brand_node_ids[0],
            "channel_url",
            "directs_to_suspicious_url",
            nodes[brand_node_ids[0]].evidence_ids + url_ev_ids[:2],
            "Impersonated brand lure directs user toward target URL.",
        )
    if "channel_url" in nodes and lure_node_ids:
        _add_edge(
            edges,
            "channel_url",
            lure_node_ids[0],
            "hosts_target_lure",
            url_ev_ids[:2] + nodes[lure_node_ids[0]].evidence_ids,
            "Target URL hosts credential, OTP, or financial capture lure.",
        )

    _add_node(
        nodes,
        "intent_hypothesis",
        "intent",
        f"Hypothesis: {primary_objective}",
        supporting_ids,
        {"label": "hypothesis_not_proof", "disclaimer": _INTENT_DISCLAIMER},
    )

    # Connect all signal/brand/lure/correlation nodes into the intent node.
    for node_id, node in list(nodes.items()):
        if node.type in {"signal", "tactic", "lure", "brand_target", "correlation"}:
            _add_edge(
                edges,
                node_id,
                "intent_hypothesis",
                "supports_hypothesis",
                node.evidence_ids,
                f"{node.label} supports '{primary_objective}' hypothesis.",
            )

    action_label = (
        "Block/Avoid interaction and verify via official domain"
        if evidence
        else "Standard verification hygiene"
    )
    _add_node(
        nodes,
        "recommended_action",
        "action",
        action_label,
        supporting_ids,
    )
    _add_edge(
        edges,
        "intent_hypothesis",
        "recommended_action",
        "recommends_action",
        supporting_ids,
        "Analytical intent hypothesis informs defensive recommended action.",
    )

    # 7. Compute calibrated risk_score (0-100) and confidence (low|medium|high, 0.0-1.0).
    if not evidence:
        risk_score = 0
    else:
        # Diminishing-returns combination: 1 - prod(1 - w_i) scaled to 100, plus multi-signal boost.
        survival = 1.0
        for item in evidence:
            survival *= 1.0 - min(0.88, float(item["weight"]) * 0.72)
        base_score = (1.0 - survival) * 100.0
        cross_bonus = 0.0
        if has_brand_impersonation and has_urgency:
            cross_bonus += 8.0
        if has_cred and (has_brand_impersonation or url_ev_ids):
            cross_bonus += 7.0
        if len({item["source"] for item in evidence}) >= 2:
            cross_bonus += 5.0
        risk_score = round(max(1.0, min(99.0, base_score + cross_bonus)))

    channel_count = sum((has_url, has_message, has_visible))
    distinct_categories = len({item["category"] for item in evidence})
    if not evidence:
        conf_score = round(min(0.65, 0.25 + 0.12 * channel_count), 2)
    else:
        max_weight = max(float(item["weight"]) for item in evidence)
        conf_score = round(
            min(
                0.96,
                0.28 + 0.12 * channel_count + 0.08 * min(4, distinct_categories) + 0.22 * max_weight,
            ),
            2,
        )

    if conf_score >= 0.72:
        conf_level: Literal["low", "medium", "high"] = "high"
    elif conf_score >= 0.45:
        conf_level = "medium"
    else:
        conf_level = "low"

    # 8. Transparent limitations.
    limitations.append(
        "All URL, lexical, and correlation checks are purely offline and static; no DNS, WHOIS, TLS certificate, or live HTTP content verification was performed."
    )
    if not has_url:
        limitations.append("No standalone URL parameter was supplied; URL-level structural checks were limited.")
    if not has_message:
        limitations.append("No email/SMS message body was supplied; message-channel context was not evaluated.")
    if not has_visible:
        limitations.append("No browser visible_text was supplied; rendered page DOM cues were not inspected.")
    if message_analysis and message_analysis.get("model_version") == "rule-fallback":
        limitations.append(
            "Offline ML message classifier artifact was unavailable; message analysis used deterministic rule extraction only."
        )

    urgency_signals: list[str] = []
    if msg_urgency_ids:
        urgency_signals.append("message_urgency")
    if vis_urgency_ids:
        urgency_signals.append("visible_text_urgency")

    return AttackChainResult(
        risk_score=risk_score,
        confidence={"level": conf_level, "score": conf_score},
        evidence=evidence,
        attacker_intent={
            "primary_objective": primary_objective,
            "supporting_evidence_ids": supporting_ids,
            "label": "hypothesis_not_proof",
            "disclaimer": _INTENT_DISCLAIMER,
        },
        attack_graph={
            "nodes": [node.to_dict() for node in nodes.values()],
            "edges": [edge.to_dict() for edge in edges],
        },
        limitations=limitations,
        detected_brands=detected_brands,
        urgency_signals=urgency_signals,
    )
