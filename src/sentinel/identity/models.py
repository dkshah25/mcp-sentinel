"""Canonical tool definition models, fingerprinting, and drift reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.canonical import hash_json

FINGERPRINT_VERSION = "v1"


class ToolFingerprint(BaseModel):
    """Deterministic fingerprint of a normalized MCP tool definition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    algorithm_version: str = FINGERPRINT_VERSION
    server_id: str
    tool_name: str
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    fingerprint: str


class DriftReport(BaseModel):
    """Comparison between an observed tool definition and its trusted baseline."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    tool_name: str
    status: Literal["new", "trusted", "drifted"]
    trusted_fingerprint: str | None = None
    observed_fingerprint: str
    changed_fields: list[str] = Field(default_factory=list)
    explanation: str


def fingerprint_tool(server_id: str, raw_tool: dict[str, Any]) -> ToolFingerprint:
    """Compute a deterministic, key-order-invariant fingerprint for an MCP tool.

    Excludes volatile transport metadata; handles missing/null/malformed fields safely.
    """
    name = raw_tool.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("tool definition must have a non-empty string 'name'")

    raw_desc = raw_tool.get("description")
    description = raw_desc if isinstance(raw_desc, str) else None

    raw_schema = raw_tool.get("inputSchema")
    input_schema = raw_schema if isinstance(raw_schema, dict) else None

    raw_ann = raw_tool.get("annotations")
    annotations = raw_ann if isinstance(raw_ann, dict) else None

    canonical_payload = {
        "v": FINGERPRINT_VERSION,
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": annotations,
    }
    fp = hash_json(canonical_payload)
    return ToolFingerprint(
        algorithm_version=FINGERPRINT_VERSION,
        server_id=server_id,
        tool_name=name,
        description=description,
        input_schema=input_schema,
        annotations=annotations,
        fingerprint=fp,
    )
