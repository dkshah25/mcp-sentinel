---
name: mcp-sentinel-gateway-operations
description: Configure, run, and troubleshoot the MCP Sentinel stdio JSON-RPC gateway.
---

# MCP Sentinel Gateway Operations

Use this skill when running or troubleshooting `sentinel serve` in front of an MCP stdio server.

## Invocation
```bash
sentinel serve --policy policies/examples/filesystem-readonly.yaml --server-id filesystem -- python my_server.py
```

## Protocol & Transport Rules
- `stdout` carries **only** newline-delimited JSON-RPC 2.0 MCP messages.
- All diagnostics, policy blocks, and upstream `stderr` go to `stderr`.
- Works with both legacy `initialize` MCP servers and 2026-07-28 stateless MCP servers.
- `tools/call` is evaluated by `PolicyEngine`; denied calls return JSON-RPC `-32001` with the original `id` and never reach upstream.
- `tools/list` responses are observed for `IdentityStore` fingerprinting; tool descriptions are treated as untrusted data.

## Troubleshooting
- Validate config and policy first: `sentinel check --config sentinel.yaml`
- Oversized messages (> `--max-bytes`, default 4 MiB) return `-32600`.
- Malformed JSON returns `-32700` without crashing the gateway.
