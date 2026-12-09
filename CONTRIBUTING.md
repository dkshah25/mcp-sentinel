# Contributing to MCP Sentinel

## Development Setup
```bash
pip install -e ".[dev]"
```

## Quality Gate
Every pull request must pass:
```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
python -m mypy
```
For frontend changes:
```bash
cd frontend && npm run build
```

## Conventions
- Typed Python (`mypy --strict`), Pydantic v2 models (`extra="forbid"`).
- Security-sensitive changes (policy, paths, gateway, approvals, API auth) require regression tests.
- Never log or persist raw secrets.
