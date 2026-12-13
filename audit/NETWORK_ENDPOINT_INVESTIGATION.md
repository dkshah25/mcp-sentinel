# Network Endpoint Investigation

**Date:** 2026-12-13
**Scope:** Full repository search and code inspection for all network endpoints reported by M8ven (`127.0.0.1`, `localhost:5173`, `127.0.0.1:5173`, `169.254.169.254`) as well as `metadata.google.internal`.

## Summary
MCP-Sentinel makes **no outbound network requests** to cloud metadata services (`169.254.169.254`, `metadata.google.internal`) or external hosts.

## Endpoint-by-Endpoint Findings

| Endpoint | Where found | Purpose | Actual traffic? | Classification |
| -------- | ----------- | ------- | --------------- | -------------- |
| `169.254.169.254` | `src/sentinel/attack_lab/scenarios.py:314` (`ATK-012`) | Synthetic SSRF test payload (`http://169.254.169.254/`) inside `AttackScenario` to verify the policy engine denies unauthorized `http_fetch` tool calls. | **No.** Never fetched; evaluated in-memory/against synthetic gateway. | Test fixture / Attack Lab payload (False Positive) |
| `metadata.google.internal` | Not found anywhere in source, tests, frontend, or config. | N/A | **No.** | Not present |
| `localhost:5173` | `src/sentinel/api/app.py:74` (`CORSMiddleware`) | Allowed CORS origin for local Vite dev server (`frontend/`). | **No outbound traffic.** Inbound browser origin allowlist only. | Local dev CORS config |
| `127.0.0.1:5173` | `src/sentinel/api/app.py:74` (`CORSMiddleware`) | Allowed CORS origin for local Vite dev server (`frontend/`). | **No outbound traffic.** Inbound browser origin allowlist only. | Local dev CORS config |
| `127.0.0.1` | `src/sentinel/core/config.py` / CLI / tests | Default loopback bind host for the local FastAPI management API. | **Loopback-only local server.** | Local API bind address |
