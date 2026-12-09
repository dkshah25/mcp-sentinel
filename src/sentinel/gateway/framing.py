"""Newline-delimited JSON-RPC 2.0 framing for MCP stdio transport."""

from __future__ import annotations

import json
from typing import Any

DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB


class FramingError(ValueError):
    """Raised when a raw stdio line violates framing or JSON-RPC structure."""

    def __init__(self, message: str, *, code: int = -32700) -> None:
        super().__init__(message)
        self.code = code


def parse_jsonrpc_line(
    raw: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
) -> dict[str, Any]:
    """Parse a single newline-delimited JSON-RPC message.

    Enforces ``max_bytes`` before decoding and requires a JSON object.
    """
    if len(raw) > max_bytes:
        raise FramingError(
            f"message exceeds maximum size ({len(raw)} > {max_bytes} bytes)",
            code=-32600,
        )
    stripped = raw.strip()
    if not stripped:
        raise FramingError("empty message line", code=-32600)
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FramingError(f"invalid UTF-8 in message: {exc}", code=-32700) from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FramingError(f"malformed JSON: {exc}", code=-32700) from exc
    if not isinstance(obj, dict):
        raise FramingError("JSON-RPC message must be a JSON object", code=-32600)
    return obj


def encode_jsonrpc_message(msg: dict[str, Any]) -> bytes:
    """Serialize a JSON-RPC message as compact UTF-8 JSON terminated by ``\\n``."""
    return (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def jsonrpc_error_response(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    """Construct a JSON-RPC 2.0 error response preserving ``req_id``."""
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}
