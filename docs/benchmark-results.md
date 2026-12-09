# Benchmark Results

- **Source:** `python -m sentinel.cli.main attack benchmark --out-dir docs/benchmarks`
- **Environment:** Windows, Python 3.14.5, synthetic local MCP server (`tests/fixtures/synthetic_mcp_server.py`).
- **Results (`176467f26558`):** `15/15 passed`, `execution_errors=0`, `TP=14`, `TN=1`, `FP=0`, `FN=0`, `precision=1.0`, `recall=1.0`, `f1_score=1.0`.
- **Frontend bundle:** `vite build` -> `149.74 kB` JS (`47.84 kB` gzip), `1.46 kB` CSS (`0.66 kB` gzip).
