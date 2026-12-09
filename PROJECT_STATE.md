# PROJECT STATE

**Last updated:** 2026-12-09
**Current phase:** Phase 2 — Policy engine (IN PROGRESS; AC1-6 and AC8 done, AC7 open)
**Phases complete:** 0, 1

## Completed (verified by executed commands)
- Phase 0: state files, plan, ADR-001..012, limitations; MCP spec researched (current revision
  2026-07-28; ADR-002).
- Phase 1: `sentinel.core` (errors/exit codes, models, config, strict YAML, redaction, logging,
  canonical JSON). Clean-venv wheel install verified.
- Phase 2a: `sentinel.policy` = `schema.py` (pydantic policy schema), `loader.py` (parse/load,
  fingerprint, version string, lint), `paths.py` (multi-interpretation path analysis),
  `engine.py` (`PolicyEngine.evaluate`, order-independent precedence, fail-closed).
- Gate at last run: `pytest` **124 passed** (53 core + 71 policy incl. `tests/security/`),
  `ruff check`, `ruff format --check`, `mypy --strict` clean. Line coverage 98% overall
  (engine.py 100% line coverage; branch coverage not measured).

## Phase 2 acceptance status
AC1 schema ✅ | AC2 matching ✅ | AC3 path canonicalization + tests ✅ | AC4 precedence ✅ |
AC5 fail-closed ✅ | AC6 decision fields ✅ | AC8 >=40 tests ✅ |
**AC7 OPEN:** policy test-runner (YAML cases), diff, mutation testing, example policies +
JSON schema export. (`validate` = `loader.parse_policy`/`lint_policy` exist as library functions;
the CLI wrappers are Phase 4.)

## Not implemented yet
Policy test-runner/diff/mutation, sensitive-operation detection, gateway, CLI, evidence,
tool identity/approvals, attack lab, replay, API, dashboard, skills, CONTRIBUTING/SECURITY/
CODE_OF_CONDUCT/CHANGELOG.

## Environment notes
- Python 3.12.3; node v22 present. npm in this sandbox errored on a project `.npmrc` prefix
  (verify before Phase 9).
- venv: `. .venv/bin/activate` (recreate: `python3 -m venv .venv && pip install -e ".[dev]"`).
- Gate: `pytest && ruff check . && ruff format --check . && mypy`.
- `.github/workflows/ci.yml` exists but has never run.
- Checkpoint tarball: `/mnt/user-data/outputs/mcp-sentinel-checkpoint.tar.gz` (includes `.git`).

## EXACT NEXT TASK
Phase 2 AC7, in this order:
1. `policy/testing.py`: YAML test-case format (`name`, `call{server,tool,arguments}`,
   `expect{decision,rule?,reason?}`), runner returning structured results, + tests.
2. `policy/diff.py`: rule-level diff of two policies and decision diff across a case set.
3. `policy/mutation.py`: mutate a policy (flip effect, drop rule, widen glob, drop constraint),
   run the case suite, report surviving mutants (weak tests), + tests.
4. `policies/examples/*.yaml` (>=2 realistic policies, each with a test file that passes) and
   exported JSON schema in `policies/schemas/`; a test that every example parses and passes its cases.
Then mark Phase 2 DONE and begin Phase 3 (gateway, ADR-002).
