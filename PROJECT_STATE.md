# PROJECT STATE

**Last updated:** 2026-12-09
**Current phase:** Phase 2 — Policy engine (NOT STARTED)
**Phases complete:** 0, 1

## Completed (verified by executed commands)
- Phase 0: state files, plan with acceptance criteria, ADR-001..009, limitations; MCP spec researched
  (current revision 2026-07-28; see ADR-002).
- Phase 1: `sentinel.core` — errors/exit codes, models, config loader, strict YAML, redaction,
  stderr-only logging, canonical JSON. Quality gate: `pytest` 53 passed (99% coverage of core),
  `ruff check`, `ruff format --check`, `mypy --strict` all clean. Wheel builds and imports from a
  clean venv (py.typed included).

## Not implemented yet
Policy engine, gateway, CLI, evidence, tool identity/approvals, attack lab, replay, API,
dashboard, skills, most docs (CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, CHANGELOG).

## Environment notes
- Python 3.12.3, node v22 available. npm in this sandbox errors on a project `.npmrc` prefix; needs
  checking before Phase 9.
- venv: `. .venv/bin/activate`; gate: `pytest && ruff check . && ruff format --check . && mypy`.
- Pinned-at-time versions: pydantic 2.14.4, PyYAML 6.0.4, pytest 9.2.0, ruff 0.17.6, mypy 2.4.1.
- `.github/workflows/ci.yml` written but never run on GitHub.

## EXACT NEXT TASK
Phase 2, step 1: create `src/sentinel/policy/` with pydantic schema (`schema.py`) for YAML policies
(version, default decision, rules with match{server,tool glob,arguments constraints,paths} and
effect{allow|deny|require_approval, log}); loader using `core.yamlio.load_yaml_mapping`; then
path canonicalization (`paths.py`) and evaluator (`engine.py`) per IMPLEMENTATION_PLAN Phase 2 AC1-AC8.
