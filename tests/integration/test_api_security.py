from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.core.config import SentinelConfig
from sentinel.core.models import Decision, ReasonCode
from sentinel.evidence.store import EvidenceStore


def test_api_auth_authorization_cors_and_endpoints(tmp_path: Path) -> None:
    cfg = SentinelConfig(data_dir=tmp_path / ".sentinel")
    app = create_app(cfg)
    client = TestClient(app)
    token = app.state.token_manager._token

    # Unauthenticated health/version succeed without secrets
    assert client.get("/api/v1/system/health").status_code == 200
    assert client.get("/api/v1/system/version").status_code == 200

    # Protected endpoints require Bearer token
    assert client.get("/api/v1/system/status").status_code == 401
    assert client.get("/api/v1/evidence").status_code == 401

    headers = {"Authorization": f"Bearer {token}"}
    st = client.get("/api/v1/system/status", headers=headers)
    assert st.status_code == 200
    assert st.json()["evidence_count"] == 0

    # Mutation requires X-Sentinel-Confirm: true
    assert (
        client.post(
            "/api/v1/approvals",
            headers=headers,
            json={
                "server_id": "fs",
                "tool_name": "write_file",
                "arguments": {},
                "policy_version": "1.0@abc",
            },
        ).status_code
        == 403
    )

    mut_headers = {**headers, "X-Sentinel-Confirm": "true"}
    issued = client.post(
        "/api/v1/approvals",
        headers=mut_headers,
        json={
            "server_id": "fs",
            "tool_name": "write_file",
            "arguments": {},
            "policy_version": "1.0@abc",
        },
    )
    assert issued.status_code == 200
    full_id = issued.json()["approval_id"]

    # List masks bearer token
    listed = client.get("/api/v1/approvals", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["approvals"][0]["approval_id"] == full_id[:8] + "..."

    # Token rotation invalidates old token
    rot = client.post("/api/v1/system/token/rotate", headers=mut_headers)
    assert rot.status_code == 200
    new_token = rot.json()["token"]
    assert client.get("/api/v1/system/status", headers=headers).status_code == 401
    assert (
        client.get(
            "/api/v1/system/status", headers={"Authorization": f"Bearer {new_token}"}
        ).status_code
        == 200
    )

    # CORS allows localhost:5173 and rejects evil origin
    cors_ok = client.options(
        "/api/v1/system/status",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert cors_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

    cors_bad = client.options(
        "/api/v1/system/status",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in cors_bad.headers

    # Evidence endpoint returns real recorded events
    EvidenceStore(cfg.data_dir / "evidence.db").record(
        request_id="r1",
        server_id="fs",
        tool_name="read_file",
        arguments={"path": "/a"},
        decision=Decision.ALLOW,
        reason_code=ReasonCode.ALLOW_RULE,
        matched_rule="r",
        policy_version="1.0@abc",
        execution_status="allowed_forwarded",
    )
    ev_res = client.get("/api/v1/evidence", headers={"Authorization": f"Bearer {new_token}"})
    assert ev_res.status_code == 200
    assert len(ev_res.json()["events"]) == 1


def test_api_ttl_bounds_and_cli_remote_host_guard(tmp_path: Path) -> None:
    import subprocess
    import sys

    from sentinel.core.errors import ExitCode

    cfg = SentinelConfig(data_dir=tmp_path / ".sentinel")
    app = create_app(cfg)
    client = TestClient(app)
    token = app.state.token_manager._token
    mut_headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Confirm": "true"}

    for bad_ttl in (0, -5, 86_401):
        res = client.post(
            "/api/v1/approvals",
            headers=mut_headers,
            json={
                "server_id": "fs",
                "tool_name": "write_file",
                "arguments": {},
                "policy_version": "1.0@abc",
                "ttl_seconds": bad_ttl,
            },
        )
        assert res.status_code == 422

    # CLI --host 0.0.0.0 must be rejected when allow_remote is false
    cfg_file = tmp_path / "sentinel.yaml"
    cfg_file.write_text("data_dir: .sentinel\n", encoding="utf-8")
    cli_res = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "sentinel.cli.main",
            "api",
            "--config",
            str(cfg_file),
            "--host",
            "0.0.0.0",  # noqa: S104
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_res.returncode == ExitCode.CONFIG
    assert "not loopback" in cli_res.stderr


def test_token_manager_posix_permission_failure_raises_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentinel.api.auth import TokenManager
    from sentinel.core.errors import ConfigError

    token_file = tmp_path / ".api_token"
    token_file.write_text("existing-token\n", encoding="utf-8")

    monkeypatch.setattr("sentinel.api.auth.os.name", "posix")

    def _fail_chmod(_path: Path, _mode: int) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr("sentinel.api.auth.os.chmod", _fail_chmod)

    with pytest.raises(ConfigError, match="failed to restrict API token permissions"):
        TokenManager(tmp_path)


def test_token_manager_posix_repairs_existing_permissive_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from sentinel.api.auth import TokenManager

    token_file = tmp_path / ".api_token"
    token_file.write_text("existing-token-value\n", encoding="utf-8")

    observed_mode = [0o100644]
    monkeypatch.setattr("sentinel.api.auth.os.name", "posix")
    monkeypatch.setattr(
        "sentinel.api.auth.os.chmod",
        lambda _p, mode: observed_mode.__setitem__(0, 0o100000 | mode),
    )
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self: SimpleNamespace(st_mode=observed_mode[0]),
    )

    mgr = TokenManager(tmp_path)
    assert mgr.verify("existing-token-value")
    assert (observed_mode[0] & 0o777) == 0o600
