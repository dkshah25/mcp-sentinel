"""Typed, versioned evidence event models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.models import Decision, ReasonCode

EVENT_SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

ExecutionStatus = Literal[
    "allowed_forwarded",
    "denied",
    "approval_required",
    "policy_error",
    "upstream_error",
    "succeeded",
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def new_event_id() -> str:
    """Return a unique event identifier."""
    return uuid4().hex


class EvidenceEvent(BaseModel):
    """Immutable, hash-chained record of a single tool-call evaluation/outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = EVENT_SCHEMA_VERSION
    event_id: str = Field(default_factory=new_event_id)
    seq: int = Field(..., ge=1)
    timestamp: str = Field(default_factory=utc_now_iso)
    request_id: str
    server_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    redacted_paths: list[str] = Field(default_factory=list)
    decision: Decision
    reason_code: ReasonCode
    matched_rule: str | None = None
    policy_version: str
    tool_fingerprint: str | None = None
    execution_status: ExecutionStatus
    response_summary: dict[str, Any] | None = None
    prev_hash: str
    event_hash: str

    def canonical_payload(self) -> dict[str, Any]:
        """Return all fields except ``event_hash`` for deterministic hashing."""
        data = self.model_dump(mode="json")
        data.pop("event_hash", None)
        return data
