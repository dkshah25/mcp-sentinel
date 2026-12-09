# Development Log

## 2026-12-09 — Session 1
- Researched MCP spec: current revision 2026-07-28 (stateless; stdio = newline-delimited JSON-RPC;
  no initialize/session; legacy <=2025-11-25 still in the wild). PyPI `mcp` is 2.3.0. Recorded ADR-002.
- Created project, git repo, venv, packaging (hatchling), AGENTS.md, plan, ADRs, limitations.
- Implemented `sentinel.core`: errors, models, canonical, yamlio, redaction, logging, config.
- Tests executed: 53 passed; coverage core 99%. ruff check/format clean; mypy strict clean.
  First gate run found 3 ruff + 2 mypy issues (assert in prod code, test-path lint, typing nits); fixed.
- Clean-venv wheel install verified (version import, py.typed present).

## 2026-12-09 — Session 1 (cont.): Phase 2a
- Implemented policy schema/loader/paths/engine. Added `DEFAULT_APPROVAL` reason code.
- Wrote 71 policy tests incl. security regressions: traversal, prefix confusion, percent/double
  encoding, backslash, NFKC fullwidth dots, `//`, NUL byte (fail-closed), tilde, case, Windows paths,
  symlink escape (blocked when resolving; documented NOT blocked when resolve_symlinks=false),
  deny-ANY vs allow-ALL semantics, list-valued paths, type-strict `equals` (True != 1).
- Gate results: 124 passed; ruff + mypy strict clean. Initially ruff flagged E501 in tests (relaxed
  for tests only) and one SIM105 in paths.py (fixed with contextlib.suppress).
- One self-caught mistake: first draft of `test_windows_paths_unresolvable` asserted the wrong
  expectation; corrected before running.
- Stopped at checkpoint: AC7 (test-runner/diff/mutation/examples) not started.
