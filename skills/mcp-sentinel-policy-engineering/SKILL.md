---
name: mcp-sentinel-policy-engineering
description: Author, validate, test, and diff MCP Sentinel YAML policies using Policy-as-Tests workflows.
---

# MCP Sentinel Policy Engineering

Use this skill when creating, reviewing, validating, testing, or diffing MCP Sentinel YAML policies.

## Policy Structure
- `schema_version: 1` (required)
- `version`: semantic version string (e.g. `"1.0.0"`)
- `default`: `deny` (recommended), `allow`, or `require_approval`
- `rules`: list of `{ id, effect (allow|deny|require_approval), match: { server, tool, arguments }, log }`
- Precedence is order-independent: `deny` > `require_approval` > `allow` > `default`.

## Workflow
1. Validate syntax and lint for risky constructs:
   ```bash
   sentinel policy validate policies/examples/filesystem-readonly.yaml
   ```
2. Run YAML test cases:
   ```bash
   sentinel policy test policies/examples/filesystem-readonly.yaml policies/examples/filesystem-readonly.tests.yaml
   ```
3. Compare two policy versions:
   ```bash
   sentinel policy diff old.yaml new.yaml --suite cases.tests.yaml
   ```

## Safety Rules
- Prefer `default: deny`.
- Avoid unconstrained `allow` rules (`server: "*"`, `tool: "*"`, no `arguments`).
- Do not invent CLI flags or policy fields not in `policies/schemas/policy.schema.json`.
