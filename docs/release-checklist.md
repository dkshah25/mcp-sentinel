# Release Checklist

- [x] `python -m pytest -q` passes
- [x] `python -m ruff check .` passes
- [x] `python -m ruff format --check .` passes
- [x] `python -m mypy` passes
- [x] `cd frontend && npm run build` passes
- [x] `python scripts/demo.py` passes
- [x] `docs/security-audit.md` and `docs/release-readiness.md` reviewed
- [ ] Tag and publish (held pending maintainer review)
