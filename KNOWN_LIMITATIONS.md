# Known Limitations

## Implemented
- Core foundation (`sentinel.core`): config, errors/exit codes, canonical JSON, redaction, stderr logging.
- Policy engine (`sentinel.policy`): schema, strict YAML loader, path analysis, deterministic engine, testing, diff, mutation.
- Stdio MCP gateway (`sentinel.gateway`): newline-delimited JSON-RPC framing, upstream process manager, `tools/call` mediation, `tools/list` observation.
- CLI (`sentinel.cli`): `init`, `check`, `inspect`, `serve`, `policy`, `trace`, `report`, `identity`, `approval`, `attack`, `replay`, `api`.
- Evidence (`sentinel.evidence`), Identity (`sentinel.identity`), Approvals (`sentinel.approvals`), Attack Lab (`sentinel.attack_lab`), Replay (`sentinel.replay`), Local API (`sentinel.api`), Dashboard (`frontend/`), and Agent Skills (`skills/`).

## Partially Implemented & Security Limitations
- **Evidence hash chain:** Detects partial tampering, but does not prevent a privileged local attacker with write access to `evidence.db` from rewriting the entire database.
- **Redaction:** Key- and pattern-based; arbitrary unknown secret formats may not be detected.
- **Replay:** Arguments redacted before evidence persistence appear as `[REDACTED]` and limit exact reconstruction.
- **Dashboard:** Covers Overview, Policies, Evidence, Identities, Approvals, and Attack Lab; Replay and Reports remain CLI-only.
- **Evidence persistence:** Best-effort at the gateway (`EvidenceError` is logged to `stderr` and does not block allowed calls), so the evidence trail is not guaranteed complete on disk/DB failure.
- **Tool identity drift:** Detection and logging only; drift does not automatically block or require approval for subsequent calls.
- **Windows token permissions:** `os.chmod(..., 0o600)` enforces mode `0600` on POSIX, whereas on Windows NTFS permissions rely on the parent directory's ACLs.
- **Windows symlinks:** 3 `os.symlink` tests skip on Windows without Developer Mode (`WinError 1314`).

## Not Implemented
- Streamable HTTP transport (stdio only).
- Signed external evidence checkpoints.
- Live re-execution in Replay (read-only policy replay only).
