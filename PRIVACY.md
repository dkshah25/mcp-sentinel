# Privacy Policy — MCP Sentinel

**Effective date:** 2026-12-13

MCP Sentinel is a local-first security policy-enforcement gateway for Model Context Protocol (MCP) tool calls. It runs on your machine and does not transmit telemetry, analytics, or user data to external servers.

## 1. Data Processed and Stored Locally

When you run MCP Sentinel, it processes MCP JSON-RPC messages (`tools/list`, `tools/call`, and related protocol traffic) between your MCP client and your configured upstream MCP server.

All persistent state is stored locally in your configured data directory (default: `.sentinel/`):

- **Execution Evidence (`evidence.db`, SQLite):** Records tool call metadata, policy decisions, timestamps, and hash-chained integrity records. Tool arguments and outputs are passed through `sentinel.core.redaction` before persistence to redact common secret patterns, though custom or unrecognized secret formats may not be caught.
- **Tool Identity Fingerprints (`identity.db`, SQLite):** Stores observed tool names, schemas, and SHA-256 fingerprints to detect tool definition drift.
- **Approvals (`approvals.db`, SQLite):** Stores single-use, expiring approval records bound to exact tool call arguments.
- **Policy Snapshots (`snapshots/`):** Stores local policy YAML snapshots for replay comparisons.
- **API Bearer Token (`.api_token`):** Stores a locally generated, cryptographically random bearer token (`secrets.token_urlsafe(32)`) with `0600` permissions on POSIX systems.

## 2. Encryption at Rest

MCP Sentinel stores its local SQLite databases and files **unencrypted** on the local filesystem. You are responsible for full-disk encryption and OS-level access controls on the host machine.

## 3. Network Communication & Telemetry

- **Telemetry:** MCP Sentinel collects **no** telemetry, crash reports, or usage analytics.
- **Outbound Network:** MCP Sentinel does not initiate outbound network connections. Any network traffic initiated by an upstream MCP server you configure is governed by that upstream server, not MCP Sentinel.
- **Local API:** The management API binds to `127.0.0.1` (loopback) by default and requires Bearer token authentication.

## 4. Third-Party Dependencies

MCP Sentinel uses standard open-source libraries (such as FastAPI, Pydantic, PyYAML, Uvicorn, React, and Vite) solely for local execution. None of these dependencies are configured to send data externally.

## 5. User Control and Deletion

You have full control over all locally stored data. To delete all recorded evidence, identities, approvals, snapshots, and tokens, stop MCP Sentinel and remove the `.sentinel/` directory (or your custom `--data-dir`).

## 6. Known Limitations

- Redaction is pattern-based and best-effort; it cannot guarantee that every sensitive value in arbitrary tool arguments is redacted.
- Local SQLite files are not encrypted at rest.
- MCP Sentinel cannot observe or govern tool calls that bypass the gateway.
