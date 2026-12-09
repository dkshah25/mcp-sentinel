from __future__ import annotations

from pathlib import Path

from sentinel.core.models import Decision, ReasonCode
from sentinel.evidence.store import EvidenceStore
from sentinel.policy.loader import parse_policy, policy_version_string
from sentinel.replay.engine import replay_event
from sentinel.replay.snapshots import PolicySnapshotStore

POLICY_A = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match: { server: fs, tool: read_file }
  - id: approve-write
    effect: require_approval
    match: { server: fs, tool: write_file }
"""

POLICY_B = """
schema_version: 1
version: "2.0"
default: deny
rules:
  - id: deny-read
    effect: deny
    match: { server: fs, tool: read_file }
"""


def test_historical_replay_and_missing_or_corrupted_snapshots(tmp_path: Path) -> None:
    p_a = parse_policy(POLICY_A)
    pv_a = policy_version_string(p_a)

    ev_store = EvidenceStore(tmp_path / "evidence.db")
    ev = ev_store.record(
        request_id="r1",
        server_id="fs",
        tool_name="read_file",
        arguments={"path": "/a.txt", "api_key": "secret-val"},
        decision=Decision.ALLOW,
        reason_code=ReasonCode.ALLOW_RULE,
        matched_rule="allow-read",
        policy_version=pv_a,
        execution_status="allowed_forwarded",
    )

    # Missing snapshot -> non-replayable, no silent fallback
    snap_store = PolicySnapshotStore(tmp_path / "snapshots")
    res_missing = replay_event(ev, mode="historical", snapshot_store=snap_store)
    assert not res_missing.replayable
    assert res_missing.non_replayable_reason is not None
    assert any("redacted:" in m for m in res_missing.missing_inputs)

    # Save snapshot A -> historical replay succeeds & is deterministic
    snap_store.save(p_a)
    res_ok = replay_event(ev, mode="historical", snapshot_store=snap_store)
    assert res_ok.replayable
    assert res_ok.replayed_decision is Decision.ALLOW
    assert res_ok.diff is not None
    assert not res_ok.diff.decision_changed

    # Corrupt snapshot -> non-replayable
    snap_file = next((tmp_path / "snapshots").glob("*.json"))
    snap_file.write_text("{corrupt", encoding="utf-8")
    res_corrupt = replay_event(ev, mode="historical", snapshot_store=snap_store)
    assert not res_corrupt.replayable


def test_current_policy_comparison_detects_decision_diff(tmp_path: Path) -> None:
    p_a = parse_policy(POLICY_A)
    p_b = parse_policy(POLICY_B)
    pv_a = policy_version_string(p_a)

    ev_store = EvidenceStore(tmp_path / "evidence.db")
    ev = ev_store.record(
        request_id="r2",
        server_id="fs",
        tool_name="read_file",
        arguments={"path": "/a.txt"},
        decision=Decision.ALLOW,
        reason_code=ReasonCode.ALLOW_RULE,
        matched_rule="allow-read",
        policy_version=pv_a,
        execution_status="allowed_forwarded",
    )
    res = replay_event(ev, mode="current", policy=p_b)
    assert res.replayable
    assert res.replayed_decision is Decision.DENY
    assert res.diff is not None
    assert res.diff.decision_changed
    assert res.diff.change_summary == "ALLOW -> DENY"
    assert res.diff.policy_changed
    assert res.diff.rule_changed
    # Evidence store was not mutated
    assert len(ev_store.list_events()) == 1
