# Implementation Plan

Each phase is DONE only when every acceptance criterion is verified by an executed test/command
recorded in DEVELOPMENT_LOG.md. Global gate: `pytest && ruff check . && ruff format --check . && mypy`.

## Phase 0 — Initialization  [DONE]
- AC: state/plan/ADR/limitations/log/backlog files exist; MCP spec researched; ADRs recorded.

## Phase 1 — Core foundation  [DONE]
- AC1: `pip install -e .` succeeds in a clean venv.
- AC2: typed core models (Decision, ReasonCode, Severity, ToolIdentity, ToolCall, PolicyDecision).
- AC3: error taxonomy with stable codes + exit codes.
- AC4: config loader (YAML+env, strict, loopback-only API default, fail-closed not disableable).
- AC5: strict YAML loader rejects duplicate keys, oversized and non-mapping documents.
- AC6: redaction removes secrets by key name and value pattern; reports redacted paths.
- AC7: logging writes only to stderr, JSON/text, redacted; refuses stdout.
- AC8: canonical JSON + sha256 helper deterministic.
- AC9: pytest, ruff, mypy-strict all pass.

## Phase 2 — Policy engine  [DONE]
- AC1: YAML policy schema (pydantic) with version, default decision, rules (allow/deny/require_approval, log flag).
- AC2: matching on server, tool (exact/glob), argument constraints (equals/regex/in/max_length), path constraints.
- AC3: path rules use canonicalization (`..`, symlinks, percent-encoding, null bytes, case on case-insensitive FS flagged); no string-prefix checks; tests for each.
- AC4: precedence: explicit deny > require_approval > allow > default; documented and tested.
- AC5: evaluation error -> deny with reason EVALUATION_ERROR (fail-closed).
- AC6: every decision has reason code, matched rule, policy version, tool identity, explanation.
- AC7: `policy validate`, `policy test` (YAML test cases), `policy diff`, mutation testing library functions with tests.
- AC8: >= 40 unit tests incl. security-boundary regression tests.

## Phase 3 — MCP gateway (stdio)  [DONE]
- AC1: newline-delimited JSON-RPC framing, size limits, malformed-input handling without crash.
- AC2: tools/call intercepted; allow -> forwarded; deny -> JSON-RPC error with same id; fail-closed on policy error.
- AC3: tools/list observed for fingerprints; other messages pass through unchanged.
- AC4: works against a real synthetic server in both protocol eras (legacy initialize + 2026-07-28 stateless).
- AC5: stdout carries only protocol messages (tested); upstream crash handled; ids preserved.

## Phase 4 — CLI  [DONE]
- AC1: `sentinel` console script registered in `pyproject.toml` and executable.
- AC2: `init`, `serve`, `inspect`, `check`, `policy validate|test|diff` implemented with `--help`, `--json` output, `--debug`, and stable exit codes.
- AC3: `init` refuses accidental overwrites unless `--force` is passed.
- AC4: `serve` keeps stdout exclusively for MCP JSON-RPC messages and sends diagnostics to stderr.
- AC5: CLI integration tests covering all commands, error paths, exit codes, and `serve` mediation.

## Phase 5 — Evidence  [DONE]
- AC: SQLite store, redacted events, hash chain with verify, trace list/show, JSON export; tamper-detection tests; no secrets persisted (tested).

## Phase 6 — Tool identity and approvals  [DONE]
- AC: stable fingerprints, drift detection tests; approvals bound to call+args hash, expiring, single-use, replay rejected; concurrency test for single-use.

## Phase 7 — Attack Lab  [DONE]
- AC: >= 12 categories each with >= 1 scenario; synthetic servers; benchmark metrics computed from real runs; mutation tests; reproducible report.

## Phase 8 — Replay  [DONE]
- AC: deterministic policy replay with decision diffs; live re-execution disabled by default and gated.

## Phase 9 — API and dashboard  [DONE]
- AC: local API (loopback, token for mutations); React+TS+Vite console on real data with empty states; TS tests pass; build succeeds.

## Phase 10 — Skills and docs  [DONE]
- AC: four valid SKILL.md skills; install/architecture/security/troubleshooting docs; examples run.

## Phase 11 — Hardening  [DONE]
- AC: full gate green; dependency audit; clean-install test; end-to-end demo script; docs audit vs. reality.
