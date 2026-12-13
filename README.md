# MCP Sentinel

**Policy-as-Tests and a local-first security control plane for the Model Context Protocol (MCP).**

MCP Sentinel sits between an MCP client and an upstream MCP server over `stdio`, enforcing deterministic YAML policies, detecting tool identity drift, gating sensitive operations with single-use approvals, and recording redacted, hash-chained execution evidence.

---

## Why MCP Sentinel?

AI agents using MCP tools can be exposed to prompt injection, path traversal, secret exfiltration, and silent tool-definition changes. MCP Sentinel provides deterministic, testable guardrails:

- **Policy-as-Tests:** Author YAML policies, validate them against a JSON schema, run YAML test suites, diff policy versions, and run mutation testing to catch weak rules.
- **Framing-Aware Stdio Gateway:** Intercepts `tools/call` and observes `tools/list` at the JSON-RPC 2.0 layer (compatible with both legacy `initialize` and 2026-07-28 stateless MCP), keeping `stdout` strictly for MCP messages and `stderr` for diagnostics.
- **Fail-Closed Enforcement:** Policy evaluation errors default to `DENY` (`EVALUATION_ERROR`).
- **Tamper-Evident Evidence:** Redacts secrets before hashing and persists every decision in a SHA-256 hash-chained SQLite store (`WAL` mode).
- **Tool Identity & Drift Detection:** Fingerprints `tools/list` definitions and flags changes against explicitly trusted baselines.
- **Atomic Single-Use Approvals:** Binds `require_approval` decisions to `(server_id, tool_name, arguments_hash, policy_version, expires_at)` using SQLite `BEGIN IMMEDIATE` conditional updates.
- **Deterministic Read-Only Replay:** Re-evaluates historical evidence against immutable policy snapshots or compares against a new policy without executing tools.
- **Attack Lab:** Benchmarks policy/gateway behavior against 14 synthetic attack categories plus a legitimate control.
- **Local API & Dashboard:** Loopback-only FastAPI `/api/v1` backend (`127.0.0.1:8765`) with Bearer token auth, `X-Sentinel-Confirm: true` mutation guard, and a React + TypeScript + Vite console.

---

## Architecture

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

---

## Quick Start

### 1. Install
```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### 2. Initialize & Validate
```bash
sentinel init
sentinel check
sentinel inspect
```

### 3. Policy-as-Tests Workflow
```bash
sentinel policy validate policies/examples/filesystem-readonly.yaml
sentinel policy test policies/examples/filesystem-readonly.yaml policies/examples/filesystem-readonly.tests.yaml
sentinel policy diff policies/examples/filesystem-readonly.yaml policies/examples/developer-workspace.yaml
```

### 4. Run the Stdio Gateway
```bash
sentinel serve --policy policies/examples/filesystem-readonly.yaml --server-id filesystem -- python my_mcp_server.py
```

### 5. Inspect Evidence, Identities, & Replay
```bash
sentinel trace list
sentinel trace verify
sentinel identity list
sentinel replay list
```

### 6. Run the Attack Lab Benchmark
```bash
sentinel attack benchmark --out-dir docs/benchmarks
```

### 7. Start the Local API & Dashboard
```bash
sentinel api
# In another terminal:
cd frontend && npm install && npm run dev
```
Open `http://127.0.0.1:5173` and paste the token from `.sentinel/.api_token`.

---

## CLI Reference

| Command | Purpose |
|---|---|
| `sentinel init` | Initialize `sentinel.yaml`, starter `policy.yaml`, and `.sentinel/` |
| `sentinel check` | Validate configuration and policy |
| `sentinel inspect` | Display policy version, fingerprint, and rules |
| `sentinel serve -- <cmd...>` | Run the stdio MCP gateway in front of an upstream server |
| `sentinel policy validate\|test\|diff` | Validate, test, and diff YAML policies |
| `sentinel trace list\|show\|verify` | Query and verify the hash-chained evidence store |
| `sentinel report export` | Export evidence events to JSON |
| `sentinel identity list\|inspect\|trust\|verify` | Manage observed and trusted tool fingerprints |
| `sentinel approval list\|inspect` | Inspect single-use approval records |
| `sentinel attack list\|inspect\|run\|benchmark\|mutations\|report` | Run synthetic Attack Lab scenarios and benchmarks |
| `sentinel replay list\|inspect\|run\|compare\|report` | Read-only historical policy replay and decision diffing |
| `sentinel api` | Start the loopback-only FastAPI backend |

---

## Documentation

- [Installation](docs/installation.md)
- [Architecture](docs/architecture.md)
- [Security Model & Limitations](docs/security.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Evidence Engine](docs/evidence.md)
- [Attack Lab](docs/attack_lab.md) & [Benchmark Results](docs/benchmark-results.md)
- [Deterministic Replay](docs/replay.md)
- [Local API](docs/api.md) & [Dashboard](docs/dashboard.md)
- [Security Audit](docs/security-audit.md) & [Release Readiness](docs/release-readiness.md)
- [![M8ven Score](https://m8ven.ai/badge/mcp/dkshah25/mcp-sentinel)](https://m8ven.ai/mcp/dkshah25/mcp-sentinel?s=readme)

## Governance

- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Privacy Policy](PRIVACY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md)
- [License (MIT)](LICENSE)
