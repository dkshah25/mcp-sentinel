from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from sentinel.core.models import ReasonCode
from sentinel.gateway.stdio import POLICY_DENIED_CODE, StdioGateway
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.policy.loader import parse_policy

SERVER_SCRIPT = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_mcp_server.py"

POLICY_YAML = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match:
      server: synth
      tool: read_file
  - id: deny-delete
    effect: deny
    match:
      server: synth
      tool: delete_file
"""


class _MemoryWriter:
    """Minimal asyncio.StreamWriter-compatible sink for capturing gateway stdout."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def messages(self) -> list[dict[str, Any]]:
        lines = bytes(self.buffer).splitlines()
        return [json.loads(line.decode("utf-8")) for line in lines if line.strip()]


async def _run_session(
    requests: list[bytes],
    *,
    log_calls: Path | None = None,
    crash_on_call: bool = False,
    max_message_bytes: int = 1024 * 1024,
    break_engine: bool = False,
) -> tuple[list[dict[str, Any]], StdioGateway]:
    cmd = [sys.executable, str(SERVER_SCRIPT)]
    if log_calls is not None:
        cmd.extend(["--log-calls", str(log_calls)])
    if crash_on_call:
        cmd.append("--crash-on-call")

    upstream = UpstreamProcess(cmd, max_message_bytes=max_message_bytes)
    gateway = StdioGateway(
        parse_policy(POLICY_YAML),
        upstream,
        server_id="synth",
        max_message_bytes=max_message_bytes,
    )
    reader = asyncio.StreamReader()
    for req in requests:
        reader.feed_data(req)
    reader.feed_eof()

    writer = _MemoryWriter()
    if break_engine:
        with patch.object(gateway._engine, "evaluate", side_effect=RuntimeError("engine exploded")):
            await gateway.run(reader, writer)  # type: ignore[arg-type]
    else:
        await gateway.run(reader, writer)  # type: ignore[arg-type]
    return writer.messages(), gateway


@pytest.mark.asyncio
async def test_legacy_era_initialize_and_mediation(tmp_path: Path) -> None:
    call_log = tmp_path / "calls.jsonl"
    requests = [
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}\n',
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
        b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n',
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a"}}}\n',
        b'{"jsonrpc":"2.0","id":"d1","method":"tools/call","params":{"name":"delete_file","arguments":{"path":"a"}}}\n',
    ]
    responses, gateway = await _run_session(requests, log_calls=call_log)
    by_id = {r["id"]: r for r in responses}

    assert by_id[1]["result"]["protocolVersion"] == "2025-11-25"
    assert "tools" in by_id[2]["result"]
    assert by_id[3]["result"]["content"][0]["text"] == "ok:read_file"
    assert by_id["d1"]["error"]["code"] == POLICY_DENIED_CODE
    assert by_id["d1"]["error"]["data"]["matched_rule"] == "deny-delete"

    # Denied call never reached upstream
    recorded = [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines()]
    assert len(recorded) == 1
    assert recorded[0]["name"] == "read_file"

    # tools/list recorded untrusted description as data, not instructions
    assert "read_file" in gateway.observed_tools
    assert gateway.observed_tools["read_file"].fingerprint


@pytest.mark.asyncio
async def test_stateless_2026_era_without_initialize(tmp_path: Path) -> None:
    call_log = tmp_path / "calls.jsonl"
    requests = [
        b'{"jsonrpc":"2.0","id":10,"method":"tools/list"}\n',
        b'{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_file","arguments":{}}}\n',
        b'{"jsonrpc":"2.0","id":12,"method":"ping"}\n',
    ]
    responses, _ = await _run_session(requests, log_calls=call_log)
    by_id = {r["id"]: r for r in responses}
    assert "tools" in by_id[10]["result"]
    assert by_id[11]["result"]["content"][0]["text"] == "ok:read_file"
    assert by_id[12]["result"] == {"echo": "ping"}


@pytest.mark.asyncio
async def test_malformed_and_oversized_messages_handled_safely() -> None:
    requests = [
        b"{not-json\n",
        b'{"jsonrpc":"2.0","id":1,"method":"ping","extra":"' + b"x" * 200 + b'"}\n',
        b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n',
    ]
    responses, _ = await _run_session(requests, max_message_bytes=100)
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["error"]["code"] == -32600
    assert responses[2]["id"] == 2
    assert responses[2]["result"] == {"echo": "ping"}


@pytest.mark.asyncio
async def test_policy_error_fails_closed() -> None:
    requests = [
        b'{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"read_file","arguments":{}}}\n',
    ]
    responses, _ = await _run_session(requests, break_engine=True)
    assert len(responses) == 1
    assert responses[0]["id"] == 99
    assert responses[0]["error"]["code"] == POLICY_DENIED_CODE
    assert responses[0]["error"]["data"]["reason_code"] == ReasonCode.EVALUATION_ERROR.value


@pytest.mark.asyncio
async def test_upstream_crash_handled_cleanly() -> None:
    requests = [
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}\n',
    ]
    responses, _ = await _run_session(requests, crash_on_call=True)
    assert responses == []
