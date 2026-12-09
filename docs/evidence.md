# MCP Sentinel Evidence Engine

## Event Format (`schema_version = 1`)
Each `EvidenceEvent` records:
- `event_id`, `seq` (1-based monotonic), `timestamp` (UTC ISO-8601), `request_id`
- `server_id`, `tool_name`, `tool_fingerprint` (when observed via `tools/list`)
- `arguments` (redacted before hashing/persistence), `redacted_paths`
- `decision`, `reason_code`, `matched_rule`, `policy_version`, `execution_status`
- `response_summary` (redacted when present)
- `prev_hash`, `event_hash`

## Hash-Chain Algorithm
- Genesis `prev_hash` is `0` repeated 64 times (`GENESIS_HASH`).
- `event_hash = sha256(canonical_json(event_without_event_hash))`.
- Verification checks `seq` continuity (`1..N`), `prev_hash` linkage, and `event_hash` integrity.

## Threat Model & Limitations
- **What it detects:** Accidental corruption, single/partial row modification, deletion, or reordering.
- **What it does NOT prevent:** A privileged local attacker with write access to `evidence.db` can rewrite the entire database and recompute all hashes. Signed external checkpoints are planned as a future enhancement.
- **Redaction:** Pattern- and key-based redaction runs before hashing and SQLite insertion, but arbitrary unknown secret formats cannot be guaranteed to be detected.
- **Fail-closed:** Evidence persistence failures are logged to `stderr` and never turn a denied tool call into an allowed call.
