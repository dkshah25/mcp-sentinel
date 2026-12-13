# M8ven Findings Reconciliation

**Repository:** `mcp-sentinel` (`0.1.0rc1`)
**Branch:** `security/m8ven-grade-improvement`
**Baseline M8ven Grade:** `C` (2026-12-09)

| ID | Original finding | Classification | Code change | Test evidence | Remaining limitation | Status |
| -- | ---------------- | -------------- | ----------- | ------------- | -------------------- | ------ |
| 1 | Source code present (`85 code files found`) | VERIFIED AS IMPLEMENTED | None | `pyproject.toml` packages `src/sentinel`; `pytest -q` passes | None | VERIFIED AS IMPLEMENTED |
| 2 | Dependencies (`4 runtime, 7 dev`) | VERIFIED AS IMPLEMENTED | None | `pyproject.toml` & `frontend/package.json` verified | Periodic dependency advisory checks recommended | VERIFIED AS IMPLEMENTED |
| 3 | Tools detected (`1 tools declared`) | SCANNER MISINTERPRETATION | None (preserved gateway architecture) | `tests/fixtures/synthetic_mcp_server.py` is test-only; gateway mediates upstream tools | M8ven heuristic detects fixture tool | FALSE POSITIVE WITH EVIDENCE |
| 4 | Tool annotations (`No tools have read-only/destructive annotations`) | SCANNER MISINTERPRETATION | None (no fake annotations added) | Gateway does not declare first-party production tools | M8ven expects server-style annotations | FALSE POSITIVE WITH EVIDENCE |
| 5 | All four hints declared on every tool (`read_file` missing hints) | SCANNER MISINTERPRETATION | None (no misleading hints added) | `read_file` is only in `tests/fixtures/synthetic_mcp_server.py` | OpenAI directory check is inapplicable to a mediating gateway | FALSE POSITIVE WITH EVIDENCE |
| 6 | Handler isolation coverage (`1/1 tools could not be matched to a handler`) | SCANNER MISINTERPRETATION | None | Gateway forwards `tools/call` to upstream stdio processes; tested in integration/protocol suites | Upstream handler code lives outside `mcp-sentinel` | FALSE POSITIVE WITH EVIDENCE |
| 7 | README present | VERIFIED AS IMPLEMENTED | Linked `PRIVACY.md` in `README.md` | `README.md` present and accurate | None | VERIFIED AS IMPLEMENTED |
| 8 | License file (`MIT`) | VERIFIED AS IMPLEMENTED | None (MIT preserved) | `LICENSE` present | None | VERIFIED AS IMPLEMENTED |
| 9 | No hardcoded API keys | VERIFIED AS IMPLEMENTED | None | `TokenManager` uses `secrets.token_urlsafe(32)` | None | VERIFIED AS IMPLEMENTED |
| 10 | Tests exist (`33 test files found`) | VERIFIED AS IMPLEMENTED | Added `tests/security/test_rate_limiting.py` | `183 passed, 4 skipped` (POSIX-only skips on Windows) | 4 POSIX-only tests require Linux/macOS runner | VERIFIED AS IMPLEMENTED |
| 11 | Tool test coverage (`1/1 tools referenced in tests (100%)`) | VERIFIED AS IMPLEMENTED | None | Fixture tools exercised in integration/protocol/security tests | None | VERIFIED AS IMPLEMENTED |
| 12 | Filesystem access scope (`9 file operations; none on sensitive paths`) | VERIFIED AS IMPLEMENTED | None | `src/sentinel/policy/paths.py` canonicalizes and enforces path rules | Upstream server path interpretation is outside gateway control | VERIFIED AS IMPLEMENTED |
| 13 | Network endpoints called (`127.0.0.1`, `localhost:5173`, `127.0.0.1:5173`, `169.254.169.254`) | FALSE POSITIVE WITH EVIDENCE | None | `audit/NETWORK_ENDPOINT_INVESTIGATION.md`: `169.254.169.254` is only a synthetic `ATK-012` payload in `src/sentinel/attack_lab/scenarios.py:314` | None | FALSE POSITIVE WITH EVIDENCE |
| 14 | Privacy policy (`No privacy policy found`) | CONFIRMED DEFECT | Created `PRIVACY.md` and linked from `README.md` | `PRIVACY.md` documents local SQLite stores, redaction, no telemetry, deletion | Redaction is best-effort; SQLite files are unencrypted at rest | FIXED |
| 15 | Authentication (`OAuth or authentication flow detected`) | VERIFIED AS IMPLEMENTED | None | `TokenManager` in `src/sentinel/api/auth.py` uses Bearer token + `hmac.compare_digest` + `X-Sentinel-Confirm: true` | Bearer token auth (not OAuth) | VERIFIED AS IMPLEMENTED |
| 16 | Rate limiting (`No rate limiting detected`) | CONFIRMED DEFECT | Added `src/sentinel/api/rate_limit.py` (`SlidingWindowRateLimiter`, `RateLimitMiddleware`) wired into `src/sentinel/api/app.py` | `tests/security/test_rate_limiting.py` (3/3 passed) | In-process per-IP limiter resets on process restart | FIXED |
| 17 | Domain consistency (`package.json is marked private`) | PARTIALLY VALID | Added `[project.urls]` to `pyproject.toml` | `pyproject.toml` & `frontend/package.json` metadata aligned | `frontend/package.json` intentionally remains `"private": true` | PARTIALLY MITIGATED |
| 18 | Tool description accuracy (`No tool handlers could be resolved`) | SCANNER MISINTERPRETATION | None | Gateway observes/mediates upstream tools; does not implement them | M8ven expects server-style handlers | FALSE POSITIVE WITH EVIDENCE |
| 19 | Language coverage (`Python project`) | VERIFIED AS IMPLEMENTED | None | Python 3.11+ + TypeScript/React frontend | None | VERIFIED AS IMPLEMENTED |
