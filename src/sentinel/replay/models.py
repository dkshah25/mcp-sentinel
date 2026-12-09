"""Typed models for deterministic replay inputs, decision diffs, and reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.models import Decision, ReasonCode

ReplayMode = Literal["historical", "current", "snapshot"]


class ReplayInput(BaseModel):
    """Reconstructed policy-evaluation input from a stored EvidenceEvent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str
    server_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    redacted_paths: list[str] = Field(default_factory=list)
    original_decision: Decision
    original_reason: ReasonCode
    original_matched_rule: str | None = None
    original_policy_version: str
    original_tool_fingerprint: str | None = None


class DecisionDiffResult(BaseModel):
    """Structured comparison between an original decision and a replayed decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_changed: bool
    change_summary: str
    rule_changed: bool
    reason_changed: bool
    policy_changed: bool
    identity_changed: bool
    explanation: str


class ReplayResult(BaseModel):
    """Structured outcome of replaying a single historical EvidenceEvent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    timestamp_utc: str
    mode: ReplayMode
    replayable: bool
    non_replayable_reason: str | None = None
    missing_inputs: list[str] = Field(default_factory=list)
    input: ReplayInput
    replay_policy_version: str | None = None
    replay_tool_fingerprint: str | None = None
    replayed_decision: Decision | None = None
    replayed_reason: ReasonCode | None = None
    replayed_matched_rule: str | None = None
    diff: DecisionDiffResult | None = None
    limitations: list[str] = Field(default_factory=list)
