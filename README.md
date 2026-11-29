# PhishGuard AI

**PhishGuard AI** is an explainable phishing and scam detection platform that combines URL analysis, message inspection, QR-code scanning, screenshot OCR, machine-learning models, passive OSINT, threat correlation, and browser protection in one project.

It is designed to help users investigate suspicious links and content, understand why something looks dangerous, and take action before opening or trusting it.

- **Backend:** FastAPI + Python
- **Web frontend:** React + TypeScript + Vite + Tailwind CSS
- **Browser extension:** Chrome/Edge Manifest V3
- **Storage:** MySQL through SQLAlchemy with an in-memory fallback
- **ML:** scikit-learn models for URLs and messages
- **Reports:** Downloadable PDF incident reports

## Key Features

### 1. URL and Brand Analysis

Analyze a URL before you visit it.

The backend checks for:

- IP-based hosts instead of normal domains
- Suspicious or unusually new domain patterns
- Punycode and IDN disguise attempts
- Unusually high-domain entropy
- Suspicious top-level domains
- Excessive subdomains or URL nesting
- Brand names mixed with lookalike characters or misspellings
- Typosquatting and brand impersonation

Example indicators include domains that imitate familiar brands through characters such as `rn`, extra hyphens, misleading subdomains, or internationalized domain names.

### 2. Suspicious Message Analysis

Inspect text from emails, SMS messages, chat apps, or social media.

The message analyzer looks for common scam patterns such as:

- Urgent deadlines
- Requests for passwords or personal information
- Financial or payment requests
- Gift-card or cryptocurrency themes
- Suspicious calls to action
- Embedded URLs
- Known phishing phrases

A trained machine-learning model adds a second opinion. The result is combined with explainable rule-based findings rather than relying only on a model score.

### 3. QR-Code Scanning

Upload a PNG or JPG containing a QR code.

PhishGuard AI:

- Decodes the QR-code payload
- Detects whether the payload is a URL
- Runs URL and brand checks when a URL is found
- Returns a warning if the destination appears suspicious

Maximum uploaded QR image size: **5 MB**.

### 4. Screenshot and Visual Phishing Detection

Upload a screenshot to detect text and visual phishing indicators.

The screenshot analyzer can:

- Extract text with Tesseract OCR
- Detect suspicious URLs inside the extracted text
- Compare the image against known visual samples using perceptual hashes
- Identify possible visual brand impersonation

For live OCR, the host must have the Tesseract executable installed.

### 5. PhishingDNA Investigation

The `/api/investigate` workflow brings evidence from multiple channels into one incident record.

It correlates:

- URL analysis
- Message analysis
- QR payloads
- Screenshot text and image indicators
- Brand impersonation findings
- ML model scores
- Passive OSINT results
- Cached and newly collected threat intelligence

It separates:

- **Overall risk score:** the final correlated decision
- **Model risk:** machine-learning-only evidence
- **Evidence quality:** how reliable the available evidence is
- **Confidence:** how strongly the system supports the conclusion

### 6. Attack Graph

PhishGuard AI creates an evidence-backed attack graph that visually represents relationships between:

- Message content
- URLs and domains
- Brand names
- Indicators
- OSINT findings
- Infrastructure
- Possible attacker intent

Intent is labeled as a **hypothesis, not proof**. The graph is meant to explain a likely attack chain, not make unsupported accusations.

### 7. Gemini-Generated Explanations

When configured, Gemini creates a structured, human-readable explanation of the investigation.

The service:

- Uses only trusted evidence returned by the platform
- Sends untrusted message or URL content in a protected prompt format
- Requires every explanation claim to match supplied evidence
- Falls back to deterministic explanations if Gemini is unavailable

Set `GEMINI_API_KEY` to enable live explanations.

### 8. Passive OSINT Enrichment

Investigations can collect passive intelligence from services such as:

- RDAP for registration and ownership metadata
- DNS-over-HTTPS for DNS records
- Certificate Transparency via crt.sh
- URLhaus
- VirusTotal
- OpenPhish when explicitly enabled

Results are cached, limited by provider rate controls, and subject to provider availability. API keys may be required for some services.

### 9. Dashboard and Incident History

The backend provides incident and dashboard APIs for:

- Viewing a summary of recent scans
- Listing saved scan history
- Opening an incident's complete investigation
- Removing saved scans
- Downloading PDF reports

When MySQL is unavailable or `DATABASE_URL` is not configured, the backend falls back to an in-memory repository for local use.

### 10. PDF Reports

Generate a downloadable PDF report for an incident.

A report can include:

- Executive summary
- Risk, model risk, and confidence
- Evidence-quality information
- Key findings
- Correlated indicators
- OSINT and brand findings
- A text summary of the attack graph

The PDF endpoint is:

```text
GET /api/reports/{incident_id}/pdf
```

### 11. Chrome and Edge Browser Extension

The Manifest V3 extension provides quick protection while browsing.

It includes:

- A popup for checking a URL
- A right-click context menu: **Check link with PhishGuard AI**
- Configurable backend URL
- A direct link to the investigation page
- Gmail scanning support
- Warning and status displays

The extension calls the backend URL-analysis endpoint. It requires the FastAPI backend to be running.

### 12. Machine-Learning Pipeline

The repository includes scripts for ingesting, cleaning, splitting, training, and evaluating ML models.

The pipeline provides:

- URL and message feature extraction
- Domain-aware or stratified dataset splitting
- Validation-model selection
- Held-out test evaluation
- JSON evaluation reports
- Saved `joblib` model artifacts

Current saved artifacts are stored under `backend/models/artifacts/`.

## How it Works

```text
User input
   ├── URL
   ├── Message or email text
   ├── QR-code image
   └── Screenshot

        ↓

Backend analyzers
   ├── Deterministic rules
   ├── Brand matching
   ├── OCR / image analysis
   ├── URL and message ML models
   └── Passive OSINT enrichment

        ↓

Risk engine
   ├── Correlates evidence
   ├── Removes duplicate indicators
   ├── Builds attack graph
   └── Calculates risk and confidence

        ↓

Frontend, browser extension, API, or PDF report
```

## Repository Structure

```text
PHISHGUARD-AI/
├── backend/
│   ├── app/
│   │   ├── api/            # API route registration
│   │   ├── db/             # Database models and setup
│   │   ├── routes/         # HTTP endpoint implementations
│   │   ├── schemas/        # Request and response models
│   │   ├── services/       # Detection and enrichment services
│   │   └── main.py         # FastAPI application entry point
│   ├── ml/                 # Dataset, feature, training, and evaluation scripts
│   ├── models/             # Saved ML artifacts and reports
│   ├── data/               # Dataset and supporting data
│   ├── tests/              # Backend test suite
│   ├── requirements.txt
│   └── pytest.ini
├── frontend/
│   ├── src/
│   │   ├── api/            # Backend API client
│   │   ├── components/     # Reusable UI components
│   │   ├── pages/          # Application screens
│   │   └── types/          # Shared TypeScript types
│   ├── package.json
│   └── vite.config.ts
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html/.css/.js
│   ├── gmail_scanner.*
│   └── icons/
└── docs/                    # Implementation and integration documentation
```

## Requirements

### Backend

- Python 3.11 or newer recommended
- Windows, Linux, or macOS
- Tesseract OCR installed for screenshot text extraction
- Optional: MySQL
- Optional: VirusTotal, Gemini, URLhaus, and OpenPhish API credentials

### Frontend

- Node.js 18 or newer recommended
- npm

### Browser Extension

- Chrome or Microsoft Edge with Developer Mode

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/endframe-exe/PHISHGUARD-AI.git
cd PHISHGUARD-AI
```

### 2. Create and Configure the Backend

```bash
cd backend
python -m venv .venv
```

Activate the environment:

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

**macOS/Linux:**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

### 3. Configure Environment Variables

Create `backend/.env` if environment-based services are needed:

```dotenv
DATABASE_URL=mysql+pymysql://user:password@localhost:3306/phishguard
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLHAUS_AUTH_KEY=your_optional_urlhaus_key
GEMINI_API_KEY=your_gemini_api_key
OPENPHISH_API_KEY=your_optional_openphish_key
```

Environment variables are optional unless you need the corresponding feature.

If `DATABASE_URL` is omitted or unavailable, the backend uses in-memory storage.

### 4. Initialize the Database

For MySQL deployments:

```bash
cd backend
alembic upgrade head
```

If using the in-memory fallback, no migration is required.

### 5. Start the Backend

From the `backend` directory:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open:

- API: <http://127.0.0.1:8000>
- Swagger documentation: <http://127.0.0.1:8000/docs>
- Health endpoint: <http://127.0.0.1:8000/api/health>

Check the health endpoint:

```bash
curl http://127.0.0.1:8000/api/health
```

### 6. Start the Frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

The default Vite address is:

- <http://127.0.0.1:5173>

The backend allows frontend origins on ports `5173`, `5174`, and `5175` for local development.

### 7. Load the Browser Extension

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the repository's `extension` folder.
5. Pin the PhishGuard extension from the extensions menu.
6. Open the extension popup and configure the backend URL if needed.

After reinstalling or updating the extension, refresh open browser tabs and Gmail pages before scanning.

## Main API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Check backend health |
| `POST` | `/api/analyze/url` | Analyze a URL |
| `POST` | `/api/analyze/message` | Analyze message or email text |
| `POST` | `/api/analyze/qr` | Decode and analyze a QR image |
| `POST` | `/api/analyze/screenshot` | OCR and analyze a screenshot |
| `POST` | `/api/investigate` | Run a complete PhishingDNA investigation |
| `GET` | `/api/incidents/{incident_id}` | Retrieve an incident |
| `GET` | `/api/history` | List saved incidents |
| `DELETE` | `/api/history/{scan_id}` | Delete a saved scan |
| `GET` | `/api/dashboard/summary` | Get dashboard totals |
| `GET` | `/api/reports/{incident_id}/pdf` | Download a PDF report |

Interactive request and response documentation is available at `/docs` while the backend is running.

## Example: Analyze a URL

```bash
curl -X POST "http://127.0.0.1:8000/api/analyze/url" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/login"}'
```

## Example: Analyze a Message

```bash
curl -X POST "http://127.0.0.1:8000/api/analyze/message" \
  -H "Content-Type: application/json" \
  -d '{"message":"Your account has been suspended. Verify now: https://example.com/login"}'
```

## Running Tests

Run the backend tests from the `backend` directory:

```bash
pytest -q
```

The backend suite covers URL analysis, message detection, brand matching, QR scanning, OCR, ML, OSINT, Gemini behavior, risk scoring, incident history, security, PDF reporting, and attack graphs.

At the last recorded verification, the suite reported **125 passing tests**.

## ML Training

The training tools are in `backend/ml/`.

Typical scripts include:

- `ingest_datasets.py`: collect and prepare data
- `clean_and_split.py`: clean and divide datasets
- `train_url_model.py`: train the URL classifier
- `train_message_model.py`: train the message classifier
- `evaluation.py`: evaluate saved models

Training output is written to `backend/models/artifacts/` and `backend/models/reports/`.

## Configuration Notes

- URL detection is offline and static. It does not execute JavaScript or follow redirects.
- Some OSINT checks require internet access and third-party API credentials.
- VirusTotal is optional but improves external threat correlation when configured.
- Screenshot OCR requires a system-level Tesseract installation.
- Message and SMS models are strongest on English text.
- A low or medium score is not a guarantee that content is safe.
- ML findings should be interpreted together with deterministic evidence and OSINT results.
- PDF text rendering may replace unsupported Unicode characters with `?` unless a Unicode font is added.

## Security and Privacy

- Do not enter real passwords or sensitive personal information into demo fields.
- Keep API keys in `.env` files and never commit them to Git.
- Do not expose a development server or database to untrusted networks.
- Third-party OSINT providers may receive submitted domain or URL information.
- Gemini receives evidence and investigation context only; configure live providers according to your privacy requirements.

## Troubleshooting

### Port 8000 is already in use

Check active listeners:

**Windows PowerShell:**

```powershell
Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
```

Then stop the old process or start Uvicorn on another port.

### Frontend cannot reach the backend

Confirm:

- Uvicorn is running
- The frontend is using `http://127.0.0.1:8000`
- CORS and proxy settings allow the frontend origin
- A firewall is not blocking local connections

### Extension cannot communicate with the backend

Confirm:

- The backend is running
- The extension backend URL is correct
- The extension has been refreshed
- Open Gmail and refresh the tab after reinstalling or reloading the extension

### OCR does not work

Install Tesseract on the host system and verify that it is available on `PATH`:

```bash
tesseract --version
```

### Database errors occur

Check:

- `DATABASE_URL` credentials
- MySQL server availability
- Database and user permissions
- Alembic migrations

Remove `DATABASE_URL` or make it unreachable only if you intentionally want the in-memory fallback.

## Documentation

Additional repository documentation includes:

- `docs/IMPLEMENTATION_STATUS.md`
- `docs/FINAL_INTEGRATION_STATUS.md`
- `docs/HACKATHON_DEMO_READINESS.md`
- `backend/docs/ML_PIPELINE.md`
- `backend/docs/OSINT_ENRICHMENT.md`
- `backend/docs/PHISHING_DNA.md`
- `extension/README.md`
- `frontend/README.md`

## License

No license is currently specified in this repository. Until a license is added, repository contents should be treated as all rights reserved by the author.

## Contributing

Contributions are welcome once repository maintainers establish contribution and licensing guidelines.

Suggested contribution areas:

- More representative phishing datasets
- Multilingual message detection
- Additional browser integrations
- Frontend visualization improvements
- Production deployment documentation
- Unicode PDF fonts
- Additional OSINT providers
- Automated browser-extension tests
