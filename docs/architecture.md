# Architecture

MCP Sentinel is a **modular monolith** (`src/sentinel/`) with clear package boundaries.

```mermaid
flowchart LR
  Client[MCP Client] -->|stdio JSON-RPC| GW[StdioGateway]
  GW -->|tools/call| PE[PolicyEngine]
  PE -->|ALLOW| UP[Upstream MCP Server]
  PE -->|REQUIRE_APPROVAL| APP[ApprovalStore]
  GW -->|tools/list| ID[IdentityStore]
  GW -->|all outcomes| EV[EvidenceStore]
  EV --> REP[ReplayEngine]
  API[FastAPI /api/v1] --> EV
  API --> ID
  API --> APP
  API --> REP
  UI[React Dashboard] -->|Bearer + X-Sentinel-Confirm| API
```

## Packages
- `sentinel.core`: Config, errors/exit codes, canonical JSON, redaction, stderr logging.
- `sentinel.policy`: Pydantic schema, strict YAML loader, path analysis, deterministic engine, testing, diff, mutation.
- `sentinel.gateway`: Newline-delimited JSON-RPC framing, `UpstreamProcess`, `StdioGateway`.
- `sentinel.evidence`: WAL-mode SQLite `EvidenceStore` with SHA-256 hash chain.
- `sentinel.identity`: `fingerprint_tool` and `IdentityStore` drift detection.
- `sentinel.approvals`: Atomic SQLite `ApprovalStore` (single-use, expiring, argument-bound).
- `sentinel.attack_lab`: Synthetic MCP scenarios, benchmark runner, mutation testing, JSON/MD reports.
- `sentinel.replay`: `PolicySnapshotStore` and read-only `replay_event`.
- `sentinel.api`: Loopback-only FastAPI `/api/v1` backend.
