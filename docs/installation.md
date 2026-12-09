# Installation

## Requirements
- **Python:** 3.11+ (tested on Python 3.12 and 3.14)
- **Node.js:** 22+ / npm 10+ (for the optional `frontend/` dashboard)

## End-User / Development Setup
```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## First-Time Initialization
```bash
sentinel init
sentinel check
```

## Starting the Local API & Dashboard
1. Start the local-only API (`127.0.0.1:8765`):
   ```bash
   sentinel api
   ```
   The bearer token is written to `.sentinel/.api_token`.
2. Start the dashboard:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
3. Open `http://127.0.0.1:5173` and paste the token from `.sentinel/.api_token`.
