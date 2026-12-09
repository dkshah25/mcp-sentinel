# Security Model & Limitations

## Implemented Protections
- **Fail-closed policy evaluation:** Evaluation errors yield `DENY` (`EVALUATION_ERROR`).
- **Path canonicalization:** Multi-interpretation path analysis (`policy/paths.py`) without naive string-prefix checks.
- **Atomic single-use approvals:** SQLite `BEGIN IMMEDIATE` + conditional `UPDATE ... WHERE consumed_at IS NULL`.
- **Pre-persistence redaction:** Secrets are redacted before evidence hashing and SQLite insertion.
- **Loopback-only API:** Defaults to `127.0.0.1`, Bearer token (`hmac.compare_digest`), `X-Sentinel-Confirm: true` for mutations, strict CORS.

## Partial Protections & Known Limitations
- **Hash-chain evidence:** Detects partial modification/deletion/reordering, but does **not** prevent a privileged local attacker with write access to `evidence.db` from rewriting the entire database.
- **Redaction:** Key- and pattern-based; arbitrary unknown secret formats may not be detected.
- **Approval bearer tokens:** `approval_id` is a bearer token for the exact bound call until consumed or expired.
- **Replay:** Redacted arguments appear as `[REDACTED]` and limit exact reconstruction if a rule inspects those fields.
- **Attack Lab:** Benchmarks run against local synthetic servers, not production MCP servers.

## Out-of-Scope Threats
- Traffic that bypasses the `sentinel serve` gateway.
- Host kernel/OS compromise or privileged local attackers.
