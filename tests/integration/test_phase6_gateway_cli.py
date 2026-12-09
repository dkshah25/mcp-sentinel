from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sentinel.approvals.store import ApprovalStore
from sentinel.core.errors import ExitCode
from sentinel.evidence.store import EvidenceStore
from sentinel.gateway.stdio import POLICY_DENIED_CODE, StdioGateway
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.identity.store import IdentityStore
from sentinel.policy.loader import parse_policy

ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_SERVER = ROOT / "tests" / "fixtures" / "synthetic_mcp_server.py"

POLICY_YAML = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: approve-read
    effect: require_approval
    match:
      server: synth
      tool: read_file
"""


class _MemoryWriter:
    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def messages(self) -> list[dict[str, Any]]:
        return [
            json.loads(line.decode("utf-8"))
            for line in bytes(self.buffer).splitlines()
            if line.strip()
        ]


@pytest.mark.asyncio
async def test_gateway_approval_issue_consume_and_replay_rejection(tmp_path: Path) -> None:
    app_store = ApprovalStore(tmp_path / "approvals.db")
    id_store = IdentityStore(tmp_path / "identity.db")
    ev_store = EvidenceStore(tmp_path / "evidence.db")
    policy = parse_policy(POLICY_YAML)

    async def _call(msgs: list[bytes]) -> list[dict[str, Any]]:
        upstream = UpstreamProcess([sys.executable, str(SYNTHETIC_SERVER)])
        gw = StdioGateway(
            policy,
            upstream,
            server_id="synth",
            evidence_store=ev_store,
            identity_store=id_store,
            approval_store=app_store,
        )
        reader = asyncio.StreamReader()
        for m in msgs:
            reader.feed_data(m)
        reader.feed_eof()
        writer = _MemoryWriter()
        await gw.run(reader, writer)  # type: ignore[arg-type]
        return writer.messages()

    # 1. Request without approval -> returns approval_id
    r1 = await _call(
        [
            b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
            b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"p":"1"}}}\n',
        ]
    )
    by_id1 = {m["id"]: m for m in r1}
    assert by_id1[2]["error"]["code"] == POLICY_DENIED_CODE
    approval_id = by_id1[2]["error"]["data"]["approval_id"]

    # 2. Re-submit with _meta.sentinel_approval_id -> succeeds
    req2 = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"p": "1"},
                    "_meta": {"sentinel_approval_id": approval_id},
                },
            }
        ).encode("utf-8")
        + b"\n"
    )
    r2 = await _call([req2])
    assert r2[0]["id"] == 3
    assert r2[0]["result"]["content"][0]["text"] == "ok:read_file"

    # 3. Replay same approval_id -> rejected
    r3 = await _call([req2])
    assert r3[0]["error"]["code"] == POLICY_DENIED_CODE
    assert r3[0]["error"]["data"]["reason_code"] == "APPROVAL_REJECTED"

    # 4. CLI identity & approval commands work on the persisted DBs
    res_trust = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "sentinel.cli.main",
            "identity",
            "trust",
            "read_file",
            "--server-id",
            "synth",
            "--db",
            str(tmp_path / "identity.db"),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_trust.returncode == ExitCode.OK

    res_app = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "sentinel.cli.main",
            "approval",
            "inspect",
            approval_id,
            "--db",
            str(tmp_path / "approvals.db"),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_app.returncode == ExitCode.OK
    assert json.loads(res_app.stdout)["status"] == "consumed"
