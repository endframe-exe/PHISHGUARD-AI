# PhishGuard AI — Final Integration & OSINT Audit

**Audit Date**: 2026-11-28  
**Verification Basis**: Direct inspection of source files, saved ML evaluation reports, `node --check` syntax checks on extension JS, live `TestClient` E2E fixture execution, `ruff check . --exclude .venv` (`All checks passed!`), and `pytest` (`125 passed` full suite; `17 passed` in targeted OSINT/ML/PhishingDNA run).

---

## 1. OSINT Verification

All OSINT providers are implemented in `backend/app/services/osint_enrichment.py` (with `backend/app/services/virustotal.py` for VirusTotal v3 and schemas in `backend/app/schemas/osint.py`). **None of the automated tests make live third-party network calls**; all provider behaviors below were verified using `httpx.MockTransport` fixtures in `backend/tests/test_osint_enrichment.py` and `backend/tests/test_url_model_and_vt.py`.

| Provider | Source Files | Actual Lookup Implementation | Configuration Requirements | Success Test | Timeout Behavior | Cache Behavior | Error Behavior |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `rdap` | `backend/app/services/osint_enrichment.py` (`lookup_rdap`) | Async `GET {rdap_base_url}/domain/{domain}` via `httpx.AsyncClient` (`follow_redirects=True`) | `PHISHGUARD_OSINT_RDAP_ENABLED=true`, optional `PHISHGUARD_RDAP_BASE_URL` | Verified (`test_rdap_successful_newly_registered_and_aged_domain`) | Returns `status="unavailable"` + limitation | Cached in `OsintTTLCache` (`PHISHGUARD_OSINT_CACHE_TTL_SECONDS`, default `300`s) | HTTP 429/5xx → `unavailable`; 404 → `no_match`; transport/JSON error → `error` |
| `dns` | `backend/app/services/osint_enrichment.py` (`lookup_dns`) | Concurrent async DoH `GET {doh_base_url}?name={domain}&type={A,AAAA,MX,NS,TXT}` | `PHISHGUARD_OSINT_DNS_ENABLED=true`, optional `PHISHGUARD_DOH_BASE_URL` | Verified (`test_dns_intelligence_collects_all_record_types`) | Returns `status="unavailable"` if all queries time out; partial errors noted | Cached in `OsintTTLCache` | Partial/full HTTP or JSON errors → `error` + limitation |
| `crtsh` | `backend/app/services/osint_enrichment.py` (`lookup_crtsh`) | Async `GET {crtsh_base_url}/?q={domain}&output=json` (capped to 25 entries) | `PHISHGUARD_OSINT_CRTSH_ENABLED=true`, optional `PHISHGUARD_CRTSH_BASE_URL` | Verified (`test_crtsh_shared_cert_limitation_and_no_match`) | Returns `status="unavailable"` + limitation | Cached in `OsintTTLCache` | HTTP 429/5xx → `unavailable`; other HTTP/JSON/connect errors → `error` |
| `urlhaus` | `backend/app/services/osint_enrichment.py` (`lookup_urlhaus`) | Async passive `POST {urlhaus_base_url}/url/` (`data={"url": url}`) | `PHISHGUARD_OSINT_URLHAUS_ENABLED=true`, optional `URLHAUS_AUTH_KEY` | Verified (`test_urlhaus_known_malicious_and_no_match`) | Returns `status="unavailable"` + limitation | Cached in `OsintTTLCache` | HTTP 401/403/429/5xx → `unavailable`; transport/JSON error → `error` |
| `virustotal` | `backend/app/services/virustotal.py`, `osint_enrichment.py` (`lookup_virustotal_osint`) | Async passive `GET https://www.virustotal.com/api/v3/urls/{url_id}` (never submits URLs) | `PHISHGUARD_OSINT_VIRUSTOTAL_ENABLED=true`, backend `VIRUSTOTAL_API_KEY` | Verified (`test_virustotal_available_with_malicious_consensus`) | Returns `status="unavailable"` + limitation | Cached in `OsintTTLCache` | Missing key / HTTP 429 / 5xx / transport error → `unavailable` |
| `openphish` | `backend/app/services/osint_enrichment.py` (`lookup_openphish`) | Async `GET {openphish_feed_url}` passive feed lookup | `PHISHGUARD_OSINT_OPENPHISH_ENABLED=true` (default `false`) | Implemented; not separately mocked in `test_osint_enrichment.py` | Returns `status="unavailable"` + limitation | Cached in `OsintTTLCache` when enabled | Non-200 → `unavailable`; `HTTPError` → `error` |

**Non-Public Target Guard**: Private, loopback, link-local, and `.local`/`.internal` targets (e.g., `169.254.169.254`) are skipped before any outbound OSINT call (`test_zero_ssrf_to_user_supplied_url` in `backend/tests/test_security.py` passed).

---

## 2. ML Verification

| Component | Dataset Source & Size | Training Script | Saved Artifact | Training Status | Held-Out Test Metrics | Loading & Prediction Status |
| --- | --- | --- | --- | --- | --- | --- |
| **URL Classifier** (`url_static_classifier`, `url-classifier-v2`, `RandomForest`) | `Training.parquet` + `Testing.parquet` (`11,430` raw → `11,416` clean; domain-aware split: `8,309` train / `1,515` val / `1,592` test) | `backend/ml/train_url_model.py` (`ml/url_features.py`) | `backend/models/artifacts/url_classifier_v2.joblib` | Trained & logged (`models/reports/url_eval_report.json`) | (`n=1,592`) Accuracy `0.8103`, Precision `0.7871`, Recall `0.7893`, F1 `0.7882`, Phishing FPR `0.1727`, CM `[[728, 152], [150, 562]]` | Loaded & verified via `backend/app/services/url_ml_scorer.py` (`test_url_ml_scorer_trained_and_missing_fallback` passed) |
| **Message Classifier** (`message_hybrid_classifier`, `message-hybrid-v2`, `LogisticRegression`) | `Dataset_5971.csv` (`5,971` raw → `5,797` clean across `ham`/`spam`/`phishing`; stratified split: `4,057` train / `870` val / `870` test) | `backend/ml/train_message_model.py` (`ml/message_features.py`) | `backend/models/artifacts/message_classifier_v2.joblib` | Trained & logged (`models/reports/message_eval_report.json`) | (`n=870`) Accuracy `0.9667`, Macro F1 `0.8901`, Phishing Precision `0.9231`, Recall `0.9114`, F1 `0.9172`, FPR `0.0076`, CM `[[725, 0, 1], [16, 44, 5], [1, 6, 72]]` | Loaded & verified via `backend/app/services/message_analyzer.py` (`test_message_analyzer_trained_and_missing_fallback` passed) |

---

## 3. PhishingDNA Verification

- **Cross-Channel Correlation**: Verified in `backend/app/api/routes.py` (`POST /api/investigate`), combining URL analysis, message classification, brand similarity, QR/OCR (when provided), ML probabilities, and OSINT observations into a single `PhishingDNAReport` with `(source, category)` deduplication in `backend/app/services/risk_engine.py`.
- **Attack Graph & Evidence Grounding**: Verified programmatically in E2E run — every `evidence_id` referenced in `attack_graph.nodes` and `attack_graph.edges` exists in `report.evidence` (`all_graph_evidence_grounded: true`), and `node_osint_intelligence` is attached only when OSINT evidence is present.
- **Attacker Intent Hypotheses**: Verified `attacker_intent.label == "hypothesis_not_proof"` with evidence-backed `primary_objective` and `supporting_evidence_ids`.

---

## 4. Extension Verification

- **Manifest & Syntax**: `extension/manifest.json` (Manifest V3, minimal `activeTab`, `contextMenus`, `storage` permissions; `http://127.0.0.1:8000/*` and `http://localhost:8000/*` host permissions) and `node --check` on `extension/popup.js` and `extension/background.js` both passed (`NODE_SYNTAX_OK`).
- **Functional Inspection**:
  - Current-page scan (`extension/popup.js`): Reads active tab URL and posts to `POST {backendUrl}/api/analyze/url`, renders classification badge, risk level, risk score (including `null`/inconclusive handling), evidence, recommendations, limitations, and HTTP 429 / backend errors.
  - Context-menu scan (`extension/background.js`): Registers `"Check link with PhishGuard AI"` on `["link"]` and posts `info.linkUrl` to `POST {backendUrl}/api/analyze/url`.
- **Execution Status**: **Implemented but untested** in a live Chrome/Edge browser runtime during this automated session.

---

## 5. End-to-End Fixture Verification (Safe Mocked OSINT)

Executed directly via `TestClient(app)` against `POST /api/investigate`:

- **Phishing Fixture** (`"URGENT: Your SBI YONO account is suspended. Verify KYC & OTP at https://sbi-yono-kyc-update.xyz/login"` + mocked RDAP 3-day domain + URLhaus match):
  - `risk_score`: `99`, `severity`: `"critical"`, `threat_classification`: `"likely_phishing"`
  - `confidence_score`: `0.96`, `evidence_quality`: `"high"`
  - `model_probabilities`: `{"message_phishing_probability": 0.9484, "url_phishing_probability": 0.8277}`
  - `attacker_intent`: `"trust_exploitation"` (`hypothesis_not_proof`)
  - `evidence`: `10` items | `attack_graph`: `9` nodes, `14` edges (`all_graph_evidence_grounded: true`) | `osint_findings`: `2`
- **Legitimate Fixture** (`"Hi team, please review the official docs at https://docs.python.org/3/library/json.html"` + mocked aged RDAP domain, no threat match):
  - `risk_score`: `18`, `severity`: `"low"`, `threat_classification`: `"low_risk_or_benign"`
  - `confidence_score`: `0.25`, `evidence_quality`: `"low"`
  - `model_probabilities`: `{"message_phishing_probability": 0.6166, "url_phishing_probability": 0.1966}`
  - `attacker_intent`: `"low_confidence_suspicious_signal"` (`hypothesis_not_proof`)
  - `evidence`: `1` item | `attack_graph`: `4` nodes, `2` edges (`all_graph_evidence_grounded: true`) | `osint_findings`: `1`

---

## 6. Feature Status Classification

| Feature | Classification | File Paths | Test Evidence |
| --- | --- | --- | --- |
| URL Detection | **Working and tested** | `backend/app/services/url_analyzer.py`, `backend/app/services/brand_analyzer.py` | `tests/test_url.py` (39), `tests/test_url_analyzer.py` (8), `tests/test_brand_analyzer.py` (6) — all passed |
| Message Detection | **Working and tested** | `backend/app/services/message_analyzer.py` | `tests/test_message_analyzer.py` (4) — all passed |
| QR Analysis | **Working and tested** | `backend/app/services/qr_scanner.py` | `tests/test_qr_scanner.py` (4) — all passed |
| Screenshot OCR | **Working and tested** | `backend/app/services/screenshot_analyzer.py` | `tests/test_screenshot_analyzer.py` (4, mocked OCR) — all passed |
| ML Training & Inference | **Working and tested** | `backend/ml/*.py`, `backend/app/services/url_ml_scorer.py` | `tests/test_ml_pipeline.py` (7), `tests/test_url_model_and_vt.py` (5) — all passed |
| OSINT (`rdap`, `dns`, `crtsh`, `urlhaus`, `virustotal`) | **Working and tested** *(mocked HTTP)* | `backend/app/services/osint_enrichment.py`, `backend/app/services/virustotal.py` | `tests/test_osint_enrichment.py` (7), `tests/test_security.py` (4) — all passed |
| OSINT (`openphish`) | **Implemented but untested** | `backend/app/services/osint_enrichment.py` (`lookup_openphish`) | Opt-in (`PHISHGUARD_OSINT_OPENPHISH_ENABLED=false`); no dedicated test case |
| PhishingDNA Investigation | **Working and tested** | `backend/app/api/routes.py`, `backend/app/services/risk_engine.py`, `backend/app/schemas/threat.py` | `tests/test_phishing_dna_e2e.py` (3), `tests/test_investigate.py` (14), `tests/test_risk_engine.py` (6) — all passed |
| Attack Graph | **Working and tested** | `backend/app/services/attack_chain.py` | `tests/test_attack_chain.py` (3), `tests/test_phishing_dna_e2e.py` (3) — all passed |
| Gemini Explanations & Fallback | **Working and tested** *(mocked client)* | `backend/app/services/gemini_explainer.py` | `tests/test_gemini_explainer.py` (3) — all passed |
| PDF Reporting | **Working and tested** | `backend/app/services/pdf_report.py` | `tests/test_investigate.py`, `tests/test_phishing_dna_e2e.py` — all passed |
| Chrome Extension | **Implemented but untested** *(syntax checked only)* | `extension/manifest.json`, `extension/popup.js`, `extension/background.js` | `node --check` passed; no browser E2E test executed |
| Frontend Web App | **Not implemented** | N/A (`frontend/` not present in workspace) | Backend CORS/endpoints tested only |
