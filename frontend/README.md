# PhishGuard AI — Frontend

React + TypeScript + Vite + Tailwind CSS SOC dashboard for PhishGuard AI.

## Environment Setup

Copy `.env.example` to `.env` if overriding the default backend URL:

```bash
cp .env.example .env
```

Default `VITE_API_BASE_URL` is `http://127.0.0.1:8000`.

## Run Commands

```bash
# 1. Install dependencies
npm install

# 2. Start Vite dev server (http://127.0.0.1:5173)
npm run dev

# 3. Type-check and build production bundle
npm run build
```

## Connected Backend Endpoints

- `GET /api/health`
- `GET /api/dashboard/summary`
- `GET /api/history` & `DELETE /api/history/{scan_id}`
- `POST /api/analyze/url`
- `POST /api/analyze/message`
- `POST /api/analyze/qr` (`multipart/form-data` with `file`)
- `POST /api/analyze/screenshot` (`multipart/form-data` with `file`)
- `POST /api/investigate`
- `GET /api/incidents/{incident_id}`
- `GET /api/reports/{incident_id}/pdf`
