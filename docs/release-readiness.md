# Release Readiness Report

## Classification
**Conditionally ready with documented non-blocking issues** for initial `0.1.0-rc1` local-first release.

## Evidence
- Backend tests, Ruff lint/format, and mypy strict type-check pass.
- Frontend TypeScript check and Vite production build succeed (`dist/`).
- End-to-end `scripts/demo.py` passes (`DEMO OK: evidence=2 chain_valid=True drift=drifted benchmark=15/15`).
- Attack Lab benchmark passes (`15/15`, `TP=14`, `TN=1`, `FP=0`, `FN=0`).

## Non-Blocking Issues
- Windows unprivileged `os.symlink` tests skip (`WinError 1314`) unless Developer Mode is enabled.
- Dashboard covers Overview, Policies, Evidence, Identities, Approvals, and Attack Lab; dedicated Replay/Reports UI tabs are CLI-only.
