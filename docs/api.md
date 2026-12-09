# MCP Sentinel Local API

## Security Model
- **Loopback-only by default:** Binds to `127.0.0.1:8765` unless `api.allow_remote: true` is explicitly configured.
- **Bearer token authentication:** Cryptographically random token stored in `<data_dir>/.api_token` (`os.chmod(..., 0o600)` on POSIX; on Windows, NTFS permissions are inherited from the directory ACLs), verified via `hmac.compare_digest`.
- **Mutation authorization:** State-changing endpoints (`POST /api/v1/system/token/rotate`, `POST /api/v1/identities/.../trust`, `POST /api/v1/approvals`) require `X-Sentinel-Confirm: true` in addition to Bearer auth.
- **CORS:** Restricted to `http://localhost:5173` and `http://127.0.0.1:5173` with `allow_credentials=False`.

## Starting the API
```bash
sentinel api
```
