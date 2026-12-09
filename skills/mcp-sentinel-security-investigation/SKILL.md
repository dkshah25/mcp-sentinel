---
name: mcp-sentinel-security-investigation
description: Inspect evidence traces, verify hash chains, check tool identity drift, inspect approvals, and run Attack Lab benchmarks.
---

# MCP Sentinel Security Investigation

Use this skill when investigating recorded MCP tool calls, verifying evidence integrity, or running Attack Lab benchmarks.

## Evidence & Hash-Chain Verification
- List events: `sentinel trace list --json`
- Show event: `sentinel trace show <event-id> --json`
- Verify hash chain: `sentinel trace verify` (exits `6` if tampered)
- Export JSON: `sentinel report export --out report.json`

## Tool Identity & Approvals
- List observed tools: `sentinel identity list`
- Explicitly trust a tool: `sentinel identity trust <tool> --server-id <id>`
- Verify baselines: `sentinel identity verify`
- Inspect approvals: `sentinel approval list` / `sentinel approval inspect <approval-id>`

## Replay & Attack Lab
- Historical replay (read-only): `sentinel replay run <event-id>`
- Current policy comparison: `sentinel replay compare <event-id> --policy new.yaml`
- Run Attack Lab benchmark: `sentinel attack benchmark --out-dir docs/benchmarks`

## Limitations
- Hash chains detect partial tampering, not a privileged local attacker rewriting the entire SQLite DB.
- Attack Lab scenarios run against synthetic local servers only.
