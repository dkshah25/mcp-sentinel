"""Typed approval record models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

ApprovalStatus = Literal["pending", "consumed", "expired"]


class ApprovalRecord(BaseModel):
    """Single-use approval bound to an exact tool call, arguments hash, and policy version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    server_id: str
    tool_name: str
    arguments_hash: str
    policy_version: str
    created_at: str
    expires_at: str
    consumed_at: str | None = None
    status: ApprovalStatus
