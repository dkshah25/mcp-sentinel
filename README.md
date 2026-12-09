# MCP Sentinel

**Policy-as-Tests and a local-first security control plane for the Model Context Protocol (MCP).**

MCP Sentinel sits between an MCP client and an upstream MCP server over stdio, enforcing deterministic YAML policies, detecting tool identity drift, gating sensitive calls with single-use approvals, and recording redacted, hash-chained execution evidence.

## Quick Start

```bash
pip install -e ".[dev]"
sentinel init
sentinel check
sentinel policy test policies/examples/filesystem-readonly.yaml policies/examples/filesystem-readonly.tests.yaml
```

## Gateway Usage

```bash
sentinel serve --policy policies/examples/filesystem-readonly.yaml --server-id filesystem -- python my_mcp_server.py
```

## Local API & Dashboard

```bash
sentinel api
# In another terminal:
cd frontend && npm install && npm run dev
```

## Documentation
- [Installation](docs/installation.md)
- [Architecture](docs/architecture.md)
- [Security Model & Limitations](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Evidence Engine](docs/evidence.md)
- [Attack Lab](docs/attack_lab.md)
- [Deterministic Replay](docs/replay.md)
- [Local API](docs/api.md)
- [Dashboard](docs/dashboard.md)
- [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Code of Conduct](CODE_OF_CONDUCT.md) | [Changelog](CHANGELOG.md)
