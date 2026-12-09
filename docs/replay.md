# MCP Sentinel Deterministic Replay

## Modes
- **Historical replay (`sentinel replay run <event-id>`):** Re-evaluates the recorded event against the exact immutable policy snapshot matching `event.policy_version`. Never falls back silently to the current policy if the snapshot is missing or corrupted.
- **Current-policy comparison (`sentinel replay compare <event-id> --policy <file>`):** Re-evaluates the recorded event against a specified current policy and reports decision/rule/reason/policy diffs.
- **Live re-execution:** Not implemented in Phase 8; all replay is strictly read-only and policy-only.

## Safety Guarantees
- Never spawns upstream MCP servers or executes tools.
- Never consumes approval tokens or mutates evidence/identity databases.

## Limitations
- Arguments redacted before evidence persistence appear as `[REDACTED]` in `ReplayInput` and are surfaced in `missing_inputs`.
