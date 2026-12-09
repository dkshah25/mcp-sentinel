"""Core immutable data models shared across Sentinel."""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

#: JSON-RPC request ids are strings or integers (``null`` ids are not valid MCP requests).
JsonRpcId = str | int


def utc_now() -> datetime:
    """Timezone-aware current UTC time."""
    return datetime.now(UTC)


class Decision(enum.StrEnum):
    """Outcome of a policy evaluation. ``log`` is an effect flag, not a decision (ADR-003)."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class ReasonCode(enum.StrEnum):
    """Stable reason codes attached to every decision."""

    ALLOW_RULE = "ALLOW_RULE"
    DENY_RULE = "DENY_RULE"
    APPROVAL_RULE = "APPROVAL_RULE"
    DEFAULT_ALLOW = "DEFAULT_ALLOW"
    DEFAULT_DENY = "DEFAULT_DENY"
    DEFAULT_APPROVAL = "DEFAULT_APPROVAL"
    EVALUATION_ERROR = "EVALUATION_ERROR"
    ARGUMENT_VIOLATION = "ARGUMENT_VIOLATION"
    PATH_VIOLATION = "PATH_VIOLATION"
    SCHEMA_DRIFT = "SCHEMA_DRIFT"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"


class Severity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ToolIdentity(_Frozen):
    """Identifies a tool as exposed by a specific upstream server."""

    server_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    schema_fingerprint: str | None = None


class ToolCall(_Frozen):
    """A normalized ``tools/call`` request."""

    request_id: JsonRpcId
    tool: ToolIdentity
    arguments: dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(_Frozen):
    """Explainable result of evaluating a policy against a tool call."""

    decision: Decision
    reason_code: ReasonCode
    matched_rule: str | None
    policy_version: str
    tool: ToolIdentity
    explanation: str = Field(min_length=1)
    log: bool = False
