# PhishGuard AI (Endframe)

Explainable multi-channel phishing detection & PhishingDNA threat intelligence platform (`backend/`, `frontend/`, and Manifest V3 `extension/`).

## Windows PowerShell Quick Start

### 1. Check for Port Conflicts (Optional)
Ensure no stale server is already bound to port `8000`:
```powershell
Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, State, OwningProcess
```

### 2. Start Backend (`http://127.0.0.1:8000`)
```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
Verify health in browser or PowerShell:
```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health
```

### 3. Start Frontend (`http://127.0.0.1:5173`)
```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\frontend
npm install
npm run dev
```
*(CORS in `backend/app/main.py` allows `localhost`/`127.0.0.1` on ports `5173`, `5174`, and `5175`.)*

### 4. Load / Reload Chrome Extension (Manifest V3)
1. Open `chrome://extensions` → Enable **Developer mode** → **Load unpacked** → select `c:\Users\akhil\Downloads\Hackathon\Endframe\extension`.
2. After reloading the extension, **refresh any open Gmail tab (`F5`)** before clicking **Scan Email with PhishGuard AI**.
