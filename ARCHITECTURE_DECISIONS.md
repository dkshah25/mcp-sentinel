# Architecture Decisions

Format: ID — decision — rationale — consequences. Status: Accepted unless noted.

## ADR-001 Modular monolith
One Python package (`sentinel`) with internal subpackages; no microservices.
Rationale: local-first, easy install, minimal ops. Boundaries are enforced by package layout.

## ADR-002 Gateway operates at the JSON-RPC layer, not on SDK session internals
Research (2026-12-09): current MCP revision is **2026-07-28** (stateless core; no `initialize`
handshake, no `Mcp-Session-Id`, servers do not initiate requests, per-request `_meta`).
Revisions <= 2025-11-25 still exist (initialize handshake, server-initiated requests such as sampling).
Decision: implement the gateway as a framing-aware JSON-RPC mediator (newline-delimited JSON over
stdio, the binding both eras share) that inspects `tools/call` / `tools/list` and passes all other
messages through unchanged. It must work with both eras and not depend on handshake state.
Consequence: we do not build the gateway on the `mcp` SDK's server/client abstractions. The official
`mcp` SDK (2.x on PyPI) may be used for synthetic attack-lab servers and compatibility tests
(Phase 3/7); that choice is revisited then and recorded here.

## ADR-003 Decision model: allow | deny | require_approval, with `log` as an effect flag
"Logging rules" modify how a decision is recorded; they are not a fourth decision.
`PolicyDecision.log: bool`. Every decision carries reason code, matched rule, policy version,
tool identity, explanation.

## ADR-004 Fail-closed is not configurable
There is no config option to disable fail-closed. `SentinelConfig` forbids unknown keys, so a
`fail_closed: false` in config is a validation error (tested).

## ADR-005 Minimal dependencies
Runtime: `pydantic` (validation), `pyyaml` (policies/config). Stdlib `sqlite3`, `argparse`,
`logging`, `asyncio`, `http.server`/ASGI decided per phase. CLI framework choice deferred to
Phase 4 (argparse unless a concrete gap is demonstrated).

## ADR-006 Strict YAML loading
YAML is loaded with `safe_load` semantics PLUS duplicate-key rejection, because silent
last-key-wins in a security policy can hide a rule. Shared by config and policy loading.

## ADR-007 Canonical JSON for hashing
`canonical_json` = sorted keys, compact separators, UTF-8, NaN/Inf rejected. It is JCS-like but
NOT RFC 8785 compliant (float formatting follows Python). Fine for self-consistent fingerprints and
hash chains; not for cross-implementation interop. Documented in KNOWN_LIMITATIONS.

## ADR-008 Logging is stderr-only and redacting
The `sentinel` logger writes only to stderr (never stdout) and passes all fields through the
redactor. Configuration refuses stdout as a log stream.

## ADR-009 Loopback-only API by default
`api.host` must be loopback unless `api.allow_remote: true` is set explicitly. State-changing API
operations will additionally require a per-install token (Phase 9).
