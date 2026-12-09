from __future__ import annotations

import pytest

from sentinel.gateway.framing import (
    FramingError,
    encode_jsonrpc_message,
    jsonrpc_error_response,
    parse_jsonrpc_line,
)


def test_roundtrip_jsonrpc_message() -> None:
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    raw = encode_jsonrpc_message(msg)
    assert raw.endswith(b"\n")
    assert b"\n" not in raw[:-1]
    assert parse_jsonrpc_line(raw) == msg


def test_rejects_oversized_message() -> None:
    raw = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
    with pytest.raises(FramingError) as exc_info:
        parse_jsonrpc_line(raw, max_bytes=10)
    assert exc_info.value.code == -32600


def test_rejects_malformed_json_and_non_object() -> None:
    with pytest.raises(FramingError) as exc1:
        parse_jsonrpc_line(b"{not-json\n")
    assert exc1.value.code == -32700

    with pytest.raises(FramingError) as exc2:
        parse_jsonrpc_line(b"[1, 2, 3]\n")
    assert exc2.value.code == -32600


def test_jsonrpc_error_response_preserves_id() -> None:
    resp = jsonrpc_error_response("abc-123", -32001, "blocked", data={"rule": "r1"})
    assert resp == {
        "jsonrpc": "2.0",
        "id": "abc-123",
        "error": {"code": -32001, "message": "blocked", "data": {"rule": "r1"}},
    }
