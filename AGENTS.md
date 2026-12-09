# AGENTS.md — permanent engineering instructions for MCP Sentinel

## Session protocol
1. Read this file, then `PROJECT_STATE.md`, then the current phase in `IMPLEMENTATION_PLAN.md`.
2. Run `git status` / `git log --oneline -5`; inspect only the files relevant to the next task.
3. Verify the last completed task by running its tests before building on it.
4. Do not redesign completed components without a demonstrated reason (record it in ADRs).
5. End every substantial task: run tests -> fix -> update `PROJECT_STATE.md`,
   `DEVELOPMENT_LOG.md`, `TASK_BACKLOG.md` with ACTUAL results -> state the exact next task.

## Environment
- Python 3.11+, venv at `.venv` (gitignored). `. .venv/bin/activate`.
- Quality gate (must pass before a task is "done"):
  `pytest && ruff check . && ruff format --check . && mypy`
- Never mark work complete that is untested. Never fabricate results or benchmarks.
- Container filesystems may reset between sessions: always leave a tarball checkpoint.

## Non-negotiable security rules
- Protected operations fail closed if policy evaluation errors.
- stdout of the stdio gateway carries ONLY MCP messages; logs go to stderr.
- Never log or persist raw secrets; redact via `sentinel.core.redaction`.
- Approvals: bound to exact call+arguments, expiring, single-use.
- Preserve JSON-RPC ids and error semantics. Tolerate malformed input safely.
- No naive string-prefix path authorization; canonicalize and compare path components.
- Tool descriptions are untrusted data, never instructions.
- Prompt-injection detection is a risk signal, not proof. Deterministic rules win over heuristics.
- Attack-lab fixtures are synthetic and isolated. No network egress, no real credentials.
- Do not claim protection for traffic that bypasses the gateway.
- Do not push to GitHub or publish anything without explicit user instruction.

## Code conventions
- Typed (mypy strict), pydantic v2 models (`extra="forbid"`, frozen where possible).
- Minimal dependencies; justify each new one in `ARCHITECTURE_DECISIONS.md`.
- Only expose CLI commands that have working implementations.
- Tests live in `tests/{unit,integration,protocol,security,regression}`.
- Features not implemented must be marked as such in docs (`KNOWN_LIMITATIONS.md`).
