# Changelog

## [Unreleased]

## [0.1.0-rc1] - 2026-12-09
- **Phase 0–1:** Core foundation (errors, models, config, strict YAML, redaction, stderr logging, canonical JSON).
- **Phase 2:** Policy engine (schema, loader, path canonicalization, deterministic evaluation, testing, diff, mutation, example policies).
- **Phase 3:** MCP stdio JSON-RPC gateway (framing, upstream process manager, `tools/call` mediation, `tools/list` observation).
- **Phase 4:** CLI (`init`, `check`, `inspect`, `serve`, `policy validate|test|diff`).
- **Phase 5:** Tamper-evident SQLite evidence engine (`trace list|show|verify`, `report export`).
- **Phase 6:** Tool identity fingerprinting/drift detection and atomic single-use approvals (`identity`, `approval`).
- **Phase 7:** Attack Lab synthetic benchmarking and mutation testing (`attack list|inspect|run|benchmark|mutations|report`).
- **Phase 8:** Deterministic read-only policy replay and immutable snapshots (`replay list|inspect|run|compare|report`).
- **Phase 9:** Local-only FastAPI `/api/v1` backend (`sentinel api`) and React + TypeScript + Vite dashboard (`frontend/`).
- **Phase 10:** Agent Skills (`skills/`) and developer/security/troubleshooting/governance documentation.
- **Phase 11:** Hardening, security audit, release-readiness artifacts, `scripts/demo.py`, and cross-platform CI (Ubuntu + Windows).
