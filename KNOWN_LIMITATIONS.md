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
