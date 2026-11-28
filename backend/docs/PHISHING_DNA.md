# PhishGuard AI — PhishingDNA Unified Threat Investigation

PhishingDNA (`POST /api/investigate`) is the central threat-intelligence correlation layer combining URL static analysis, message classification, QR payload inspection, screenshot OCR, ML predictions, brand similarity, and passive OSINT enrichment into a single `PhishingDNAReport`.

## Unified Risk & Separation Invariants

- **Deduplication (No Double-Counting)**: `app/services/risk_engine.py` deduplicates evidence by `(source, category)` before computing `risk_score`, `severity`, `confidence_score`, and `evidence_quality`.
- **Separated Outputs**:
  - `risk_score` (`0–100`) & `severity` (`low` | `medium` | `high` | `critical`)
  - `model_probabilities` (raw ML probabilities, e.g. `message_phishing_probability`, `url_phishing_probability`, never used as standalone proof)
  - `confidence_score` (`0.0–1.0`) & `confidence_level` (`low` | `medium` | `high`)
  - `evidence_quality` (`low` | `medium` | `high`)
  - `threat_classification` (`likely_phishing` | `suspicious` | `low_risk_or_benign`)

## Backward-Compatible `PhishingDNAReport` Additions

All existing fields remain unchanged for frontend and Chrome extension compatibility. New optional/defaulted fields:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `executive_summary` | `str` | `""` | Concise summary combining headline, risk, confidence, and evidence quality. |
| `evidence_quality` | `"low" \| "medium" \| "high"` | `"low"` | Corroboration tier of non-ML and cross-channel evidence. |
| `model_probabilities` | `dict[str, float \| None]` | `{}` | Raw ML probabilities kept separate from final `risk_score` and `confidence_score`. |
| `osint_findings` | `list[dict[str, Any]]` | `[]` | Structured `OsintObservation` records from RDAP, DNS, crt.sh, URLhaus, VirusTotal, OpenPhish. |
| `source_provenance` | `list[str]` | `[]` | Ordered list of analyzers, ML models, OSINT providers, and explainer mode used. |
