# Development Log

## 2026-12-09 — Session 1
- Researched MCP spec: current revision 2026-07-28 (stateless; stdio = newline-delimited JSON-RPC;
  no initialize/session; legacy <=2025-11-25 still in the wild). PyPI `mcp` is 2.3.0. Recorded ADR-002.
- Created project, git repo, venv, packaging (hatchling), AGENTS.md, plan, ADRs, limitations.
- Implemented `sentinel.core`: errors, models, canonical, yamlio, redaction, logging, config.
- Tests executed: 53 passed; coverage core 99%. ruff check/format clean; mypy strict clean.
  First gate run found 3 ruff + 2 mypy issues (assert in prod code, test-path lint, typing nits); fixed.
- Clean-venv wheel install verified (version import, py.typed present).
