from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sentinel.core.errors import ExitCode
from sentinel.core.models import Decision, ReasonCode
from sentinel.evidence.store import EvidenceStore
from sentinel.policy.loader import parse_policy, policy_version_string
from sentinel.replay.snapshots import PolicySnapshotStore


def _cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "sentinel.cli.main", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_replay_cli_e2e_policy_a_to_b(tmp_path: Path) -> None:
    pol_a_path = tmp_path / "policy_a.yaml"
    pol_a_path.write_text(
        """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match: { server: fs, tool: read_file }
""",
        encoding="utf-8",
    )
    pol_b_path = tmp_path / "policy_b.yaml"
    pol_b_path.write_text(
        """
schema_version: 1
version: "2.0"
default: deny
rules:
  - id: approve-read
    effect: require_approval
    match: { server: fs, tool: read_file }
""",
        encoding="utf-8",
    )

    p_a = parse_policy(pol_a_path.read_text(encoding="utf-8"))
    pv_a = policy_version_string(p_a)
    db = tmp_path / "evidence.db"
    snap_dir = tmp_path / "snapshots"
    PolicySnapshotStore(snap_dir).save(p_a)

    ev = EvidenceStore(db).record(
        request_id="req-1",
        server_id="fs",
        tool_name="read_file",
        arguments={"path": "/workspace/a.txt"},
        decision=Decision.ALLOW,
        reason_code=ReasonCode.ALLOW_RULE,
        matched_rule="allow-read",
        policy_version=pv_a,
        execution_status="allowed_forwarded",
    )

    # 1. List & inspect
    r_list = _cli(["replay", "list", "--db", str(db), "--json"])
    assert r_list.returncode == ExitCode.OK
    assert len(json.loads(r_list.stdout)["events"]) == 1

    r_insp = _cli(["replay", "inspect", ev.event_id, "--db", str(db), "--json"])
    assert r_insp.returncode == ExitCode.OK

    # 2. Historical replay against A
    r_hist = _cli(
        [
            "replay",
            "run",
            ev.event_id,
            "--db",
            str(db),
            "--snapshots-dir",
            str(snap_dir),
            "--json",
        ]
    )
    assert r_hist.returncode == ExitCode.OK
    hist_data = json.loads(r_hist.stdout)
    assert hist_data["replayable"] is True
    assert hist_data["replayed_decision"] == "allow"

    # 3. Compare against B and write reports
    rep_dir = tmp_path / "reports"
    r_cmp = _cli(
        [
            "replay",
            "compare",
            ev.event_id,
            "--db",
            str(db),
            "--policy",
            str(pol_b_path),
            "--out-dir",
            str(rep_dir),
            "--json",
        ]
    )
    assert r_cmp.returncode == ExitCode.OK
    cmp_data = json.loads(r_cmp.stdout)
    assert cmp_data["diff"]["change_summary"] == "ALLOW -> REQUIRE_APPROVAL"

    # 4. Print saved Markdown report
    r_rep = _cli(["replay", "report", cmp_data["run_id"], "--out-dir", str(rep_dir)])
    assert r_rep.returncode == ExitCode.OK
    assert "ALLOW -> REQUIRE_APPROVAL" in r_rep.stdout
