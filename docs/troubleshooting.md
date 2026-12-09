# Troubleshooting

## `sentinel` command not found
Ensure your virtual environment is activated, or invoke via `python -m sentinel.cli.main --help`.

## Policy validation errors (`POLICY_INVALID`, exit code 4)
Run `sentinel policy validate <policy.yaml>` to see exact schema or duplicate-key errors.

## `sentinel trace verify` fails (`EVIDENCE_ERROR`, exit code 6)
The SQLite evidence hash chain failed verification (modified, deleted, or reordered rows). Inspect `sentinel trace verify --json` for the exact sequence/hash mismatch.

## Approval rejected (`APPROVAL_REJECTED`)
Approvals are single-use, expiring, and bound to `(server_id, tool_name, arguments_hash, policy_version)`. Re-submit with a fresh `approval_id` from `error.data.approval_id`.

## API returns `401 Unauthorized` or `403 Forbidden`
- `401`: Check that `Authorization: Bearer <token>` matches `.sentinel/.api_token`.
- `403`: Mutation endpoints require `X-Sentinel-Confirm: true`.
- Rotate a compromised token with `POST /api/v1/system/token/rotate`.
