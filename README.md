# MCP Sentinel

> The security control plane for AI agents.

**Status: early development (Phases 0-1 complete, Phase 2 in progress). Not usable end-to-end yet.**
See `PROJECT_STATE.md` for exactly what exists and what does not.

MCP Sentinel is a local-first, open-source control plane between AI agents and their
MCP tools. Its core idea is **Policy-as-Tests**: a policy is testable before deployment,
enforceable during execution, and verifiable after execution.

## What works today

- Core data models, error taxonomy and exit codes
- Strict config loading (YAML + env) with loopback-only API defaults
- Secret redaction and stderr-only structured logging
- Canonical JSON hashing primitives
- Policy engine core: YAML schema, deterministic evaluation, hardened path authorization
  (library only; no CLI yet)

Nothing else is implemented yet (no gateway, no CLI, no dashboard, no evidence store).

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check . && mypy
```

License: MIT.
