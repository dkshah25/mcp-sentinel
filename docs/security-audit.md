# Security Audit (Phase 11)

## Scope
Audited `sentinel.core`, `sentinel.policy`, `sentinel.gateway`, `sentinel.evidence`, `sentinel.identity`, `sentinel.approvals`, `sentinel.replay`, `sentinel.attack_lab`, `sentinel.api`, and `frontend/`.

## Findings & Residual Risks
- **Low / Informational — Local SQLite privileged attacker:** A local attacker with write access to `evidence.db`, `identity.db`, or `approvals.db` can rewrite SQLite state. Mitigated partially by hash-chain verification (`evidence.db`); external signed checkpoints are deferred.
- **Low / Informational — Approval bearer token:** `approval_id` acts as a bearer token for the exact bound `(server_id, tool_name, arguments_hash, policy_version)` until consumed or expired. Stripped from `_meta` before forwarding upstream.
- **Low / Informational — Redaction coverage:** Pattern/key redaction runs before evidence persistence, but unknown secret formats cannot be guaranteed to be detected.
- **Confirmed Controls:** Fail-closed policy evaluation, atomic SQLite `BEGIN IMMEDIATE` single-use approval consumption (tested with 8 concurrent workers), loopback-only API default (`127.0.0.1`), `hmac.compare_digest` token verification, and `X-Sentinel-Confirm: true` mutation guard.
