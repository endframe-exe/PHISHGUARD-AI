# PhishGuard AI — Hackathon Demo Readiness Report

**Branch**: `feat/threat-intelligence`  
**Verified Date**: 2026-11-29  
**Backend Verification**: `ruff check . --exclude .venv` (`All checks passed!`) | `pytest -q` (`125 passed`, 1 `starlette.testclient` deprecation warning).

---

## 1. Branch & Frontend Integration Status

- **Current Branch (`feat/threat-intelligence`)**: Contains the full FastAPI backend (`backend/`), trained ML models (`backend/models/artifacts/`), passive OSINT engine, PhishingDNA investigation pipeline, PDF reporter, and Manifest V3 Chrome extension (`extension/`).
- **Frontend Location**: The React/Vite frontend (`frontend/`) is on **`origin/main`** (and `origin/feature/message_analyzer`), **not** checked out on `feat/threat-intelligence`.
- **Integration Procedure**:
  1. Bring `frontend/` into an integration branch from `origin/main` (e.g., `git checkout -b integration/final-demo && git checkout origin/main -- frontend`).
  2. Set `frontend/.env` with `VITE_USE_MOCK_API=false` and `VITE_API_BASE_URL=http://127.0.0.1:8000`.
  3. Fix the **known frontend ↔ backend mismatch** in `origin/main:frontend/src/services/qrScanner.ts` (see Section 3 below) before running live QR scans from the web UI.

---

## 2. Verified Working Features (Actually Executed)

| Feature | Verification Method | Observed Result |
| --- | --- | --- |
| **Static URL Detection & Brand Impersonation** | `pytest` (`test_url.py`, `test_url_analyzer.py`, `test_brand_analyzer.py`) | `39 + 8 + 6` passed; zero outbound network requests on `/api/analyze/url` |
| **Message Analysis & Hybrid ML Classifier** | `pytest` (`test_message_analyzer.py`, `test_ml_pipeline.py`) | `4 + 7` passed; `message_classifier_v2.joblib` (`LogisticRegression`, test accuracy `0.9667`, phishing F1 `0.9172`, FPR `0.0076`) |
| **URL ML Classifier & Missing-Model Fallback** | `pytest` (`test_ml_pipeline.py`, `test_url_model_and_vt.py`) | `7 + 5` passed; `url_classifier_v2.joblib` (`RandomForest`, test accuracy `0.8103`, F1 `0.7882`, FPR `0.1727`) |
| **QR Image Decoder (`/api/analyze/qr`)** | `pytest` (`test_qr_scanner.py`) | `4` passed (valid QR, non-URL QR, magic-byte rejection, 5 MB limit) |
| **Screenshot OCR & ImageHash (`/api/analyze/screenshot`)** | `pytest` (`test_screenshot_analyzer.py`, mocked OCR) | `4` passed (graceful missing-Tesseract fallback, magic-byte validation) |
| **Passive OSINT Enrichment** (`rdap`, `dns`, `crtsh`, `urlhaus`, `virustotal`) | `pytest` (`test_osint_enrichment.py`, `test_security.py`, mocked `httpx.MockTransport`) | `7 + 4` passed (success, timeout, error, cache, rate limit, private-IP SSRF guard) |
| **PhishingDNA `/api/investigate`, AttackGraph, Risk Engine, PDF** | `pytest` (`test_phishing_dna_e2e.py`, `test_investigate.py`, `test_risk_engine.py`) + live `TestClient` E2E run | `3 + 14 + 6` passed. Phishing fixture: `risk_score=99` (`critical`), `confidence_score=0.96`, `9` nodes / `14` edges (`all_graph_evidence_grounded=true`), valid `%PDF`. Legitimate fixture: `risk_score=18` (`low`, `low_risk_or_benign`), `confidence_score=0.25`. |
| **Gemini Explainer & Deterministic Fallback** | `pytest` (`test_gemini_explainer.py`, mocked client) | `3` passed (valid grounded output, hallucinated ID fallback, outage fallback) |
| **Security Middleware (CORS, Rate Limit, Safe Logging, Zero SSRF)** | `pytest` (`test_security.py`, `test_security_and_integration.py`) | `4 + 4` passed (`chrome-extension://*`, `localhost:5173`, rate limits, no secret leaks) |

---

## 3. Untested Features & Known Defects

### Untested Features (Not Executed Live in This Session)
1. **Chrome Extension Live Browser Runtime** (`extension/`): `manifest.json` and `node --check` on `popup.js` and `background.js` passed (`NODE_SYNTAX_OK`), and backend `/api/analyze/url` + `chrome-extension://*` CORS passed in `pytest`, **but interactive Chrome browser execution** (*Scan Current Page*, *Open Full Investigation*, *Right-click Check Link*, *Backend unavailable*, *Inconclusive UI*) **was not run in a live Chrome window here** and must be verified manually before demo.
2. **Frontend Web App (`origin/main:frontend/`)**: Not present on `feat/threat-intelligence`; not built or executed in this session.
3. **OpenPhish OSINT Feed (`lookup_openphish`)**: Implemented in `osint_enrichment.py` (`PHISHGUARD_OSINT_OPENPHISH_ENABLED=false` by default); no dedicated test case yet.
4. **Live Third-Party APIs (Gemini / VirusTotal / RDAP / crt.sh / URLhaus / MySQL)**: Automated tests mock external APIs and use in-memory SQLite/memory fallback; live network latency and quotas depend on host connectivity and `backend/.env`.

### Known Defects & Model Calibration Findings
1. **Frontend `qrScanner.ts` ↔ Backend `/api/analyze/qr` Mismatch (`origin/main`)**:
   - `origin/main:frontend/src/services/qrScanner.ts` sends `Content-Type: application/json` with `{ raw_text }`, whereas `feat/threat-intelligence` `POST /api/analyze/qr` expects `multipart/form-data` (`file: UploadFile` PNG/JPG).
   - **Fix needed on integration**: Update `frontend/src/services/qrScanner.ts` to upload `FormData` with `file` (or call `POST /api/investigate` with `{ qr_payload: raw_text }` for raw text payloads).
2. **URL Classifier False-Positive Rate (`0.1727` on held-out test set)**:
   - Static URL features alone (without WHOIS/HTML) produce false positives on some short benign URLs (e.g., `https://example.com/about` → `0.9608`).
   - **Mitigation already active**: `app/api/routes.py` does NOT emit `url_ml_classifier` risk evidence when zero deterministic URL/brand signals exist (`example.com/about` stays `risk_score=0`), logging the ML probability in `limitations` and `model_probabilities` instead.
3. **Legitimate Message with Embedded URL Probability (`0.6166`)**:
   - Inspection of `data/processed/msg_train.parquet` showed **0.000% (`0 / 3,382`)** of `ham` messages in `Dataset_5971.csv` contain URLs, vs ~16% of `spam` and `phishing` messages. Thus benign messages containing a URL (e.g., `"Hi team, please review the official docs at https://docs.python.org/3/library/json.html"`) score `phishing_probability = 0.6166`.
   - **Mitigation already active**: `routes.py` requires `phishing_probability >= 0.65` to emit `ml_phishing_classifier` evidence, so the legitimate fixture remained `risk_score=18` (`low_risk_or_benign`, `confidence_score=0.25`).
4. **Secrets & Tracked Data Check**:
   - `backend/.env` is properly gitignored (`.env` and `.env.*` in `.gitignore`) and **not** tracked in `git ls-files`.
   - Public Kaggle/Mendeley datasets (`backend/data/raw/*.parquet`, `Dataset_5971.csv`) and trained `.joblib` artifacts are tracked in git for reproducibility; ensure no private user data is ever added to `backend/data/`.

---

## 4. Exact Run Commands

### Backend (FastAPI)
```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```
Verify health: `http://127.0.0.1:8000/api/health` | Swagger docs: `http://127.0.0.1:8000/docs`

### Chrome Extension (Manual Load & Test Checklist)
1. Open `chrome://extensions` → Enable **Developer mode** → **Load unpacked** → select `c:\Users\akhil\Downloads\Hackathon\Endframe\extension`.
2. **Scan Current Page**: Open `https://docs.python.org/3/` → click PhishGuard AI icon → click **Scan Current Page** → verify `inconclusive` / `0` evidence renders cleanly.
3. **Right-click Check Link**: Right-click any `http://`/`https://` link → **Check link with PhishGuard AI** → verify badge updates (`OK` / count).
4. **Open Full Investigation**: Click **Open Full Investigation** → verify it navigates to `frontendUrl/?url=...` (or `/investigate`).
5. **Backend Unavailable**: Stop `uvicorn` → click **Scan Current Page** → verify red error banner displays without crashing.

---

## 5. Hackathon Demo Sequence (Recommended 3-Minute Flow)

1. **Chrome Extension Quick Scan**: Show extension popup scanning a benign page (`OK` / `inconclusive` handling) and a suspicious lookalike URL (`http://sbi-yono-kyc-update.xyz/login`).
2. **Unified PhishingDNA Investigation (`POST /api/investigate`)**: Submit the phishing SMS with embedded URL:
   - `"URGENT: Your SBI YONO account is suspended. Verify your KYC and OTP immediately at https://sbi-yono-kyc-update.xyz/login"`
   - Highlight: separated `risk_score` vs `model_probabilities` vs `confidence_score` vs `evidence_quality`, grounded `AttackGraph` nodes/edges, `hypothesis_not_proof` attacker intent, OSINT observations, and Gemini explanation.
3. **Legitimate Contrast Check**: Submit `"Hi team, please review the official docs at https://docs.python.org/3/library/json.html"` → show `low_risk_or_benign` (`risk_score=18`), demonstrating low false-positive behavior.
4. **PDF Export**: Click/call `GET /api/reports/{incident_id}/pdf` to download the structured Phishing DNA PDF report.

---

## 6. Backup Plan if External APIs Fail During Demo

- **Gemini API Outage / Quota / Timeout**: `gemini_explainer.py` automatically switches to the deterministic template fallback (`generation_mode="deterministic_fallback"`) using verified evidence IDs and appends a transparency note to `limitations`.
- **VirusTotal / RDAP / DNS / crt.sh / URLhaus Offline or Rate-Limited**: `osint_enrichment.py` enforces a `3.0s` timeout per provider, logs `status="unavailable"`/`"error"` in `osint_findings` and `limitations`, and never crashes local static + ML analysis.
- **Fast Offline Demo Mode**: Set `PHISHGUARD_OSINT_ENABLED=false` in `backend/.env` if venue Wi-Fi is unstable; all static URL, brand, message, QR, OCR, ML, AttackGraph, deterministic explanation, and PDF features continue working 100% offline.
- **Database Unavailable**: `scan_repository.py` automatically falls back to in-memory storage so `/api/investigate`, `/api/incidents/{id}`, `/api/history`, `/api/dashboard/summary`, and `/api/reports/{id}/pdf` continue working during the demo.
