# Known Limitations (verified or by-design)

1. **Not yet implemented:** gateway, CLI, policy engine, evidence store, approvals, attack lab,
   replay, API, dashboard, skills. See PROJECT_STATE.md.
2. **Canonical JSON is not RFC 8785.** Floats serialize per Python `json`; fingerprints are only
   guaranteed stable within this implementation (ADR-007).
3. **Redaction is best-effort.** Key-name and pattern based; unknown secret formats in free text
   can leak. Key matching is substring-based, so benign keys such as `max_tokens` are redacted
   (deliberate over-redaction).
4. **Gateway can only protect traffic routed through it.** (Applies once implemented.)
5. **Hash chains (Phase 5) will detect tampering, not prevent a privileged attacker from rewriting
   the whole store.**
6. **CI workflow is untested** until it has run on a real GitHub runner.
7. **Path analysis scope (Phase 2):** shell/environment expansion (`$HOME`, backticks, globs) is not
   modeled; Windows drive/UNC paths are treated as unresolvable ("not within"); symlink resolution
   reflects only the gateway host's filesystem and is subject to TOCTOU races (verified by test:
   with `resolve_symlinks: false` a symlink escape is NOT detected).
8. **Regex safety:** Python `re` has no timeout. Mitigations: pattern <= 256 chars, evaluated string
   <= 4096 chars (longer -> fail-closed), and a lint heuristic for nested quantifiers. Catastrophic
   patterns within those bounds remain possible.
9. **Sensitive-operation detection and heuristic risk signals are not implemented yet** (planned in
   `inspection/`); only deterministic rules exist.
10. **Policy test runner, diff and mutation testing are not implemented yet** (Phase 2 AC7).
