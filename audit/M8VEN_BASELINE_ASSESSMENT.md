# M8ven Baseline Assessment

**Target:** `mcp-sentinel` (`0.1.0rc1`)
**Baseline M8ven Grade:** `C` (Scan date: `2026-12-09`, 19 findings)
**Branch:** `security/m8ven-grade-improvement`

## Baseline Verification
- `python -m pytest -q`: `180 passed, 4 skipped` (4 POSIX-only tests skipped on Windows)
- `python -m ruff check .`: `All checks passed!`
- `python -m ruff format --check .`: `112 files already formatted`
- `python -m mypy`: `Success: no issues found in 80 source files`
- `frontend` `npm run typecheck` & `npm run build`: passed

## All 19 M8ven Findings

| # | Finding | M8ven observation | Actual implementation | Severity | Classification | Proposed action |
| - | ------- | ----------------- | --------------------- | -------- | -------------- | --------------- |
| 1 | Source code present | 85 code files found | Production source under `src/sentinel/` and `frontend/src/` is present and packaged via `pyproject.toml`. | Info | VERIFIED AS IMPLEMENTED | None required; maintain packaging integrity. |
| 2 | Dependencies | 4 runtime dependencies (7 dev), declared in `pyproject.toml` | `fastapi`, `pydantic`, `pyyaml`, `uvicorn` runtime; 7 dev deps in `pyproject.toml`. | Info | VERIFIED AS IMPLEMENTED | Audit runtime/dev/frontend deps and document. |
| 3 | Tools detected | 1 tools declared | `tests/fixtures/synthetic_mcp_server.py` declares `read_file` (and `delete_file`) for testing. MCP-Sentinel itself is a stdio policy gateway (`src/sentinel/gateway/stdio.py`), not a first-party tool server. | Info | SCANNER MISINTERPRETATION | Document gateway architecture clearly; do not add fake production tools. |
| 4 | Tool annotations | No tools have read-only/destructive annotations | No first-party production tools exist; the detected tool is a test fixture. | Medium | SCANNER MISINTERPRETATION | Document why tool annotations do not apply to a mediating gateway. |
| 5 | All four hints declared on every tool | `1/1 tools missing one or more hints — read_file (missing: readOnlyHint, destructiveHint, idempotentHint, openWorldHint)` | `read_file` is in `tests/fixtures/synthetic_mcp_server.py`, not production. | High (M8ven red) | SCANNER MISINTERPRETATION | Clarify test-fixture status in docs; never add misleading hints. |
| 6 | Handler isolation coverage | `1/1 tools could not be matched to a handler we could read; handler-content checks were skipped` | Gateway forwards `tools/call` to upstream stdio processes; handlers live in upstream servers, not in `mcp-sentinel`. | Medium | SCANNER MISINTERPRETATION | Document gateway mediation & expand gateway/policy/handler isolation tests. |
| 7 | README present | README found | `README.md` exists and documents CLI, quick start, and architecture. | Info | VERIFIED AS IMPLEMENTED | Link `PRIVACY.md` and clarify gateway vs. server architecture. |
| 8 | License file | License file present | `LICENSE` (MIT) is present. | Info | VERIFIED AS IMPLEMENTED | Preserve MIT license. |
| 9 | No hardcoded API keys | No hardcoded API keys detected | Verified; API tokens are generated at runtime via `secrets.token_urlsafe(32)`. | Info | VERIFIED AS IMPLEMENTED | Maintain secret-scanning in CI. |
| 10 | Tests exist | 33 test files found | Comprehensive `tests/{unit,integration,protocol,security,regression}` suite. | Info | VERIFIED AS IMPLEMENTED | Expand security regression tests. |
| 11 | Tool test coverage | `1/1 tools referenced in tests (100%)` | Synthetic fixture tools are exercised in integration/protocol/security tests. | Info | VERIFIED AS IMPLEMENTED | Add additional edge-case tests for gateway, policy, and paths. |
| 12 | Filesystem access scope | 9 file operations; none on sensitive paths | Path normalization/authorization in `src/sentinel/policy/paths.py` canonicalizes paths and rejects traversal/NUL. | Info | VERIFIED AS IMPLEMENTED | Add targeted path-security edge-case tests (UNC, Unicode, symlink, etc.). |
| 13 | Network endpoints called | `4 unique hosts called: 127.0.0.1, localhost:5173, 127.0.0.1:5173, 169.254.169.254` | `127.0.0.1` is local API bind default; `localhost:5173` & `127.0.0.1:5173` are CORS origins in `src/sentinel/api/app.py`; `169.254.169.254` is ONLY a synthetic SSRF test payload in `src/sentinel/attack_lab/scenarios.py` (`ATK-012`), never called. | Medium | FALSE POSITIVE WITH EVIDENCE | Document in `audit/NETWORK_ENDPOINT_INVESTIGATION.md`. |
| 14 | Privacy policy | `No privacy policy found — required by Claude and OpenAI directories` | No `PRIVACY.md` exists in the repository. | High (M8ven red) | CONFIRMED DEFECT | Create `PRIVACY.md` grounded in actual behavior and link from `README.md`. |
| 15 | Authentication | OAuth or authentication flow detected | `TokenManager` in `src/sentinel/api/auth.py` implements Bearer token auth with `hmac.compare_digest` and `X-Sentinel-Confirm: true` for mutations. | Info | VERIFIED AS IMPLEMENTED | Add/verify auth edge-case tests; clarify it is Bearer token auth (not OAuth). |
| 16 | Rate limiting | No rate limiting detected | `src/sentinel/api/app.py` has no rate limiting on auth, replay, attack lab, or mutation endpoints. | Medium | CONFIRMED DEFECT | Implement minimal, local-first in-process rate limiting and document its limitations. |
| 17 | Domain consistency | `The only package.json is marked private, so it is not published to npm and carries no publisher identity to cross-check` | `frontend/package.json` is `"private": true` for the local React dashboard; primary distribution is Python `mcp-sentinel` in `pyproject.toml`. | Medium | PARTIALLY VALID | Ensure `pyproject.toml` and `frontend/package.json` metadata/URLs are consistent. |
| 18 | Tool description accuracy | `No tool handlers could be resolved, so descriptions could not be checked against behavior` | Same root cause as #3/#6: gateway mediates upstream tools rather than implementing first-party tool handlers. | Medium | SCANNER MISINTERPRETATION | Document gateway mediation model clearly. |
| 19 | Language coverage | `Python project — full analysis including deep data-flow (taint), same coverage as JS/TS.` | Python 3.11+ backend/gateway + TypeScript/React frontend. | Info | VERIFIED AS IMPLEMENTED | Document supported languages/platforms accurately. |
