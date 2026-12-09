---
name: mcp-sentinel-development
description: Develop, test, and verify changes in the MCP Sentinel repository following its quality gate and security rules.
---

# MCP Sentinel Development & Testing

Use this skill when implementing features, fixing bugs, or running checks in MCP Sentinel.

## Repository Layout
- `src/sentinel/core/` — models, config, errors, redaction, canonical JSON, logging
- `src/sentinel/policy/` — schema, loader, paths, engine, testing, diff, mutation
- `src/sentinel/gateway/` — stdio JSON-RPC framing, upstream manager, `StdioGateway`
- `src/sentinel/evidence/` — SQLite `EvidenceStore`, hash chain
- `src/sentinel/identity/` — `IdentityStore`, `fingerprint_tool`
- `src/sentinel/approvals/` — atomic `ApprovalStore`
- `src/sentinel/attack_lab/` — synthetic scenarios, benchmark runner, reports
- `src/sentinel/replay/` — `PolicySnapshotStore`, read-only `replay_event`
- `src/sentinel/api/` — local-only FastAPI `/api/v1` backend
- `frontend/` — React + TypeScript + Vite dashboard

## Quality Gate
Run before marking any task complete:
```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
python -m mypy
```
For frontend changes:
```bash
cd frontend && npm run build
```
