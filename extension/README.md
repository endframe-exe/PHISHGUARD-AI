# PhishGuard AI — Chrome Extension (Manifest V3)

Browser-based phishing protection integrating URL analysis, right-click link inspection, and **user-triggered Gmail Email Phishing Detection**.

## Features

- **Current Page URL Scan**: Click **Scan Current Page** in the popup (`POST /api/analyze/url`).
- **Context Menu Link Check**: Right-click any link → **Check link with PhishGuard AI** (`POST /api/analyze/url`).
- **Gmail Email Phishing Detection**:
  - Injects a compact **PhishGuard AI** bar inside opened Gmail messages (`https://mail.google.com/*`).
  - Runs **only on explicit user click** (**Scan Email with PhishGuard AI**).
  - Extracts sender, subject, body text, and embedded URLs (unwrapping Google redirect wrappers passively).
  - Routes analysis through `background.js` to `POST /api/investigate` and `POST /api/analyze/url` for extracted URLs.
  - Displays risk level, classification, risk score/confidence (when returned), sender/subject, extracted URLs, and evidence reasons.

## Privacy & Security Behavior

- **No automatic scanning**: Emails are never scanned or transmitted unless you click **Scan Email with PhishGuard AI**.
- **No OAuth or Gmail credentials**: Uses minimal `activeTab`, `contextMenus`, and `storage` permissions.
- **No auto-visiting links**: Extracted URLs are never opened or fetched by the extension.
- **Backend-only transmission**: Requests go only to your configured `backendUrl` (default `http://127.0.0.1:8000`).

## Installation & Reload Instructions

1. Start the FastAPI backend:
   ```powershell
   cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
   .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
   ```
2. Open Chrome/Edge → `chrome://extensions` → Enable **Developer mode**.
3. Click **Load unpacked** (or click the **Reload** icon on the existing PhishGuard AI card) and select `c:\Users\akhil\Downloads\Hackathon\Endframe\extension`.
4. Open `https://mail.google.com`, open any email, and click **Scan Email with PhishGuard AI**.

## Known Limitations

- Relies on Gmail's web DOM selectors (`.a3s`, `.gD`, `h2.hP`); major Gmail UI redesigns may require selector updates.
- Does not scan email attachments or inline images automatically.
- Live Gmail UI rendering must be verified manually in Chrome after loading the unpacked extension.
