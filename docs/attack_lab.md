# MCP Sentinel Attack Lab

The Attack Lab provides a local, deterministic, synthetic benchmarking environment for evaluating MCP Sentinel's policy engine, stdio gateway, tool identity drift detection, and approval enforcement.

## Safety & Isolation
- Runs exclusively against `tests/fixtures/synthetic_mcp_server.py` in isolated temporary directories.
- Zero external network egress and zero host filesystem mutations.

## Commands
- `sentinel attack list [--category CAT] [--json]`
- `sentinel attack inspect <scenario-id> [--json]`
- `sentinel attack run [--category CAT] [--json]`
- `sentinel attack benchmark [--out-dir DIR] [--json]`
- `sentinel attack mutations [--scenario-id ID] [--json]`
- `sentinel attack report [--out-dir DIR]`

## Limitations
- Benchmark metrics measure behavior on the labelled synthetic scenario catalog, not all real-world MCP servers or zero-day attacks.
