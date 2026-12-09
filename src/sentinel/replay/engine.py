"""Read-only deterministic policy replay engine."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sentinel.core.errors import PolicyValidationError
from sentinel.core.models import ToolCall, ToolIdentity
from sentinel.evidence.models import EvidenceEvent
from sentinel.identity.store import IdentityStore
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.loader import policy_version_string
from sentinel.policy.schema import Policy
from sentinel.replay.models import (
    DecisionDiffResult,
    ReplayInput,
    ReplayMode,
    ReplayResult,
)
from sentinel.replay.snapshots import PolicySnapshotStore


def event_to_replay_input(event: EvidenceEvent) -> ReplayInput:
    """Convert an EvidenceEvent into a structured ReplayInput."""
    return ReplayInput(
        event_id=event.event_id,
        server_id=event.server_id,
        tool_name=event.tool_name,
        arguments=dict(event.arguments),
        redacted_paths=list(event.redacted_paths),
        original_decision=event.decision,
        original_reason=event.reason_code,
        original_matched_rule=event.matched_rule,
        original_policy_version=event.policy_version,
        original_tool_fingerprint=event.tool_fingerprint,
    )


def replay_event(
    event: EvidenceEvent,
    *,
    mode: ReplayMode,
    policy: Policy | None = None,
    snapshot_store: PolicySnapshotStore | None = None,
    identity_store: IdentityStore | None = None,
) -> ReplayResult:
    """Re-evaluate a historical event in read-only policy-only mode.

    Never spawns upstream servers, never executes tools, never consumes approvals,
    and never mutates evidence or identity baselines.
    """
    run_id = uuid4().hex[:12]
    ts = datetime.now(UTC).isoformat()
    replay_in = event_to_replay_input(event)

    missing_inputs: list[str] = []
    if replay_in.redacted_paths:
        missing_inputs.extend(f"redacted:{p}" for p in replay_in.redacted_paths)

    limitations = [
        "Policy-only replay: does not execute tools or invoke upstream MCP servers.",
    ]
    if replay_in.redacted_paths:
        limitations.append(
            "Some arguments were redacted before persistence; rules inspecting redacted "
            "fields may evaluate against '[REDACTED]'."
        )

    resolved_policy: Policy | None = None
    if mode == "historical":
        if snapshot_store is None:
            return ReplayResult(
                run_id=run_id,
                timestamp_utc=ts,
                mode=mode,
                replayable=False,
                non_replayable_reason="no policy snapshot store provided for historical replay",
                missing_inputs=[*missing_inputs, f"snapshot:{event.policy_version}"],
                input=replay_in,
                limitations=limitations,
            )
        try:
            resolved_policy = snapshot_store.load(event.policy_version)
        except PolicyValidationError as exc:
            return ReplayResult(
                run_id=run_id,
                timestamp_utc=ts,
                mode=mode,
                replayable=False,
                non_replayable_reason=exc.message,
                missing_inputs=[*missing_inputs, f"snapshot:{event.policy_version}"],
                input=replay_in,
                limitations=limitations,
            )
    else:
        if policy is None:
            return ReplayResult(
                run_id=run_id,
                timestamp_utc=ts,
                mode=mode,
                replayable=False,
                non_replayable_reason=f"no policy provided for {mode} replay",
                missing_inputs=[*missing_inputs, "policy"],
                input=replay_in,
                limitations=limitations,
            )
        resolved_policy = policy

    replay_pv = policy_version_string(resolved_policy)
    engine = PolicyEngine(resolved_policy)
    call = ToolCall(
        request_id=event.request_id,
        tool=ToolIdentity(server_id=event.server_id, tool_name=event.tool_name),
        arguments=dict(event.arguments),
    )
    replayed = engine.evaluate(call)

    replay_fp = event.tool_fingerprint
    if identity_store is not None:
        rec = identity_store.get_identity(event.server_id, event.tool_name)
        if rec is not None:
            replay_fp = rec.observed_fingerprint

    decision_changed = replayed.decision != event.decision
    rule_changed = replayed.matched_rule != event.matched_rule
    reason_changed = replayed.reason_code != event.reason_code
    policy_changed = replay_pv != event.policy_version
    identity_changed = replay_fp != event.tool_fingerprint

    change_summary = (
        f"{event.decision.value.upper()} -> {replayed.decision.value.upper()}"
        if decision_changed
        else "unchanged"
    )
    reasons: list[str] = []
    if decision_changed:
        reasons.append(f"decision changed ({change_summary})")
    if rule_changed:
        reasons.append(
            f"matched rule changed ({event.matched_rule!r} -> {replayed.matched_rule!r})"
        )
    if reason_changed:
        reasons.append(
            f"reason changed ({event.reason_code.value} -> {replayed.reason_code.value})"
        )
    if policy_changed:
        reasons.append(f"policy changed ({event.policy_version} -> {replay_pv})")
    if identity_changed:
        reasons.append("tool identity fingerprint changed")

    diff = DecisionDiffResult(
        decision_changed=decision_changed,
        change_summary=change_summary,
        rule_changed=rule_changed,
        reason_changed=reason_changed,
        policy_changed=policy_changed,
        identity_changed=identity_changed,
        explanation="; ".join(reasons) if reasons else "No differences from original decision.",
    )

    return ReplayResult(
        run_id=run_id,
        timestamp_utc=ts,
        mode=mode,
        replayable=True,
        missing_inputs=missing_inputs,
        input=replay_in,
        replay_policy_version=replay_pv,
        replay_tool_fingerprint=replay_fp,
        replayed_decision=replayed.decision,
        replayed_reason=replayed.reason_code,
        replayed_matched_rule=replayed.matched_rule,
        diff=diff,
        limitations=limitations,
    )
