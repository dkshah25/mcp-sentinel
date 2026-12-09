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

## 2026-12-09 — Session 2: Phase 2b (AC7)
- Implemented `src/sentinel/policy/testing.py`, `src/sentinel/policy/diff.py`, and `src/sentinel/policy/mutation.py`.
- Added `policies/examples/filesystem-readonly.yaml` + `.tests.yaml`, `policies/examples/developer-workspace.yaml` + `.tests.yaml`, and exported `policies/schemas/policy.schema.json`.
- Added 11 new tests: 4 in `tests/unit/test_policy_testing.py`, 2 in `tests/unit/test_policy_diff.py`, 3 in `tests/unit/test_policy_mutation.py`, 2 in `tests/integration/test_example_policies.py`.
- `pytest` (with `PYTHONPATH=src`): **132 passed, 3 failed** (pre-existing `os.symlink` tests fail on Windows with `WinError 1314`). `ruff` and `mypy` not installed in this Windows environment.
- Fixed Windows symlink test handling in `tests/security/test_path_authorization.py` and `tests/unit/test_policy_paths.py` (skip only on `WinError 1314`).
- Installed dev dependencies and ran full gate: `pytest` **132 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (43 files), `mypy` clean (35 source files). Phase 2 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 3 (MCP stdio gateway)
- Implemented `src/sentinel/gateway/framing.py`, `src/sentinel/gateway/upstream.py`, and `src/sentinel/gateway/stdio.py`.
- Added synthetic MCP server fixture `tests/fixtures/synthetic_mcp_server.py` (supporting both legacy `initialize` and 2026-07-28 stateless eras).
- Added 4 framing unit tests (`tests/unit/test_gateway_framing.py`) and 5 protocol/security tests (`tests/protocol/test_gateway_stdio.py`).
- Full gate: `pytest` **141 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (50 files), `mypy` clean (42 source files). Phase 3 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 4 (Sentinel CLI)
- Registered `sentinel = "sentinel.cli.main:main"` in `pyproject.toml` and implemented `src/sentinel/cli/{__init__.py,main.py,commands.py}`.
- Implemented `init`, `check`, `inspect`, `serve`, `policy validate`, `policy test`, `policy diff` with `--json`, `--debug`, and stable `ExitCode` handling.
- Updated `README.md` with installation, quick start, CLI reference, example config, policy testing workflow, and gateway invocation.
- Added 16 CLI integration tests in `tests/integration/test_cli.py` (testing the installed executable, help, init overwrite protection, check/inspect, policy validate/test/diff, and `serve` stdout/stderr separation).
- Full gate: `pytest` **154 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (54 files), `mypy` clean (46 source files). Phase 4 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 5 (Tamper-evident Evidence Engine)
- Implemented `src/sentinel/evidence/{__init__.py,models.py,chain.py,store.py}` with versioned `EvidenceEvent`, SHA-256 hash chain (`GENESIS_HASH` = `0*64`), pre-persistence redaction, WAL-mode SQLite store, and `verify_chain`.
- Integrated evidence recording into `StdioGateway` (fail-closed on evidence errors: never turns a denied call into an allowed call).
- Added CLI commands `sentinel trace list|show|verify` and `sentinel report export`.
- Added `docs/evidence.md`, 6 unit/security tests in `tests/unit/test_evidence_store.py`, and integration test in `tests/integration/test_evidence_gateway_cli.py`.
- Full gate: `pytest` **161 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (61 files), `mypy` clean (52 source files). Phase 5 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 6 (Tool Identity & Approvals)
- Implemented `src/sentinel/identity/{__init__.py,models.py,store.py}` (`fingerprint_tool`, `IdentityStore`, explicit `trust`, drift detection).
- Implemented `src/sentinel/approvals/{__init__.py,models.py,store.py}` (`ApprovalStore` with atomic SQLite `BEGIN IMMEDIATE` + conditional `UPDATE ... WHERE consumed_at IS NULL`, injectable UTC clock, exact call+args+policy binding).
- Integrated `IdentityStore` and `ApprovalStore` into `StdioGateway` (`_meta.sentinel_approval_id` stripped before forwarding) and added `sentinel identity list|inspect|trust|verify` and `sentinel approval list|inspect` CLI commands.
- Added `tests/unit/test_identity.py`, `tests/unit/test_approvals.py` (including 8-worker concurrent consumption test), and `tests/integration/test_phase6_gateway_cli.py`.
- Full gate: `pytest` **166 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (70 files), `mypy` clean (61 source files). Phase 6 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 7 (Attack Lab & Security Benchmarking)
- Implemented `src/sentinel/attack_lab/{__init__.py,models.py,scenarios.py,runner.py,report.py}` with 14 attack categories + legitimate control (15 executable scenarios).
- Added CLI commands `sentinel attack list|inspect|run|benchmark|mutations|report`.
- Ran `python -m sentinel.cli.main attack benchmark --out-dir docs/benchmarks`: `15/15 passed | TP=14 TN=1 FP=0 FN=0`.
- Added `docs/attack_lab.md`, `tests/unit/test_attack_lab_metrics.py`, and `tests/integration/test_attack_lab_e2e.py`.
- Full gate: `pytest` **169 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (79 files), `mypy` clean (68 source files). Phase 7 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 8 (Deterministic Replay)
- Implemented `src/sentinel/replay/{__init__.py,models.py,snapshots.py,engine.py,report.py}` with immutable `PolicySnapshotStore` (integrity-verified by `policy_version`), read-only `replay_event` (`historical`, `current`, `snapshot` modes; no silent fallback on missing/corrupted snapshots), and `DecisionDiffResult`.
- Wired `PolicySnapshotStore` into `cmd_serve` and added CLI commands `sentinel replay list|inspect|run|compare|report`.
- Added `docs/replay.md`, `tests/unit/test_replay.py`, and `tests/integration/test_replay_e2e.py`.
- Full gate: `pytest` **172 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (87 files), `mypy` clean (75 source files). Phase 8 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 9 (Local API & Security Dashboard)
- Implemented `src/sentinel/api/{__init__.py,auth.py,app.py}` with FastAPI `/api/v1`, loopback-only default, `TokenManager` (`secrets.token_urlsafe(32)` + `hmac.compare_digest`), `X-Sentinel-Confirm: true` mutation authorization, and strict CORS (`http://localhost:5173`, `http://127.0.0.1:5173`).
- Added `sentinel api` CLI command and `tests/integration/test_api_security.py`.
- Built React + TypeScript + Vite dashboard in `frontend/` (`tsc --noEmit && vite build` succeeded in 761ms).
- Added `docs/api.md` and `docs/dashboard.md`.
- Full backend gate: `pytest` **173 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (93 files), `mypy` clean (79 source files). Phase 9 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 10 (Agent Skills & Documentation)
- Created 4 Agent Skills under `skills/{mcp-sentinel-policy-engineering,mcp-sentinel-gateway-operations,mcp-sentinel-security-investigation,mcp-sentinel-development}/SKILL.md`.
- Created `docs/{installation,architecture,security,troubleshooting}.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and updated `README.md`.
- Added `tests/integration/test_docs_and_skills.py` (2 passed), `ruff check .` clean, `ruff format --check .` clean (106 files), `mypy` clean (80 source files). Phase 10 marked DONE.

## 2026-12-09 — Session 2 (cont.): Phase 11 (Hardening & Release Readiness)
- Created `scripts/demo.py` and verified end-to-end execution (`DEMO OK: policy=1.0.0@8c178a4e2b15 evidence=2 chain_valid=True drift=drifted benchmark=15/15`).
- Created `docs/{security-audit,release-readiness,benchmark-results,compatibility,release-checklist}.md`.
- Full backend gate: `pytest` **175 passed, 3 skipped**, `ruff check .` clean, `ruff format --check .` clean (112 files), `mypy` clean (80 source files).
- Frontend gate: `npm run build` (`tsc --noEmit && vite build`) succeeded in 756ms.
- Classification: **Conditionally ready with documented non-blocking issues** for `0.1.0-rc1`. Phase 11 marked DONE.
