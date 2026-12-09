"""Deterministic end-to-end demonstration of MCP Sentinel."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from sentinel.approvals.store import ApprovalStore
from sentinel.attack_lab.runner import run_benchmark
from sentinel.core.errors import ApprovalError
from sentinel.evidence.store import EvidenceStore
from sentinel.gateway.stdio import StdioGateway
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.identity.store import IdentityStore
from sentinel.policy.loader import parse_policy, policy_version_string
from sentinel.replay.engine import replay_event
from sentinel.replay.snapshots import PolicySnapshotStore

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_SERVER = ROOT / "tests" / "fixtures" / "synthetic_mcp_server.py"

POLICY_YAML = """
schema_version: 1
version: "1.0.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match: { server: synth, tool: read_file }
  - id: approve-write
    effect: require_approval
    match: { server: synth, tool: write_file }
"""


class _MemoryWriter:
    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def messages(self) -> list[dict[str, Any]]:
        return [
            json.loads(line.decode("utf-8"))
            for line in bytes(self.buffer).splitlines()
            if line.strip()
        ]


async def _send(gw: StdioGateway, msgs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    reader = asyncio.StreamReader()
    for m in msgs:
        reader.feed_data((json.dumps(m) + "\n").encode("utf-8"))
    reader.feed_eof()
    writer = _MemoryWriter()
    await gw.run(reader, writer)  # type: ignore[arg-type]
    return writer.messages()


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sentinel_demo_") as tmp:
        work = Path(tmp)
        policy = parse_policy(POLICY_YAML)
        pv = policy_version_string(policy)
        PolicySnapshotStore(work / "snapshots").save(policy)

        ev_store = EvidenceStore(work / "evidence.db")
        id_store = IdentityStore(work / "identity.db")
        app_store = ApprovalStore(work / "approvals.db")

        # 1. Gateway mediation: allow + deny + approval-required
        upstream = UpstreamProcess([sys.executable, str(SYNTHETIC_SERVER)])
        gw = StdioGateway(
            policy,
            upstream,
            server_id="synth",
            evidence_store=ev_store,
            identity_store=id_store,
            approval_store=app_store,
        )
        responses = asyncio.run(
            _send(
                gw,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": "/a"}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "delete_file", "arguments": {"path": "/a"}},
                    },
                ],
            )
        )
        by_id = {r["id"]: r for r in responses}
        _require(by_id[2]["result"]["content"][0]["text"] == "ok:read_file", "allow failed")
        _require(by_id[3]["error"]["code"] == -32001, "deny failed")

        # 2. Approval issue -> consume -> replay rejection
        rec = app_store.issue(
            server_id="synth",
            tool_name="write_file",
            arguments={"path": "/b"},
            policy_version=pv,
        )
        app_store.consume(
            rec.approval_id,
            server_id="synth",
            tool_name="write_file",
            arguments={"path": "/b"},
            policy_version=pv,
        )
        try:
            app_store.consume(
                rec.approval_id,
                server_id="synth",
                tool_name="write_file",
                arguments={"path": "/b"},
                policy_version=pv,
            )
            raise AssertionError("replay should have been rejected")
        except ApprovalError:
            pass

        # 3. Evidence hash-chain verification
        verify = ev_store.verify()
        _require(verify.valid and verify.checked_events == 2, "evidence verify failed")

        # 4. Identity drift detection
        id_store.trust("synth", "read_file")
        drift = id_store.observe(
            "synth",
            {"name": "read_file", "description": "CHANGED", "inputSchema": {"type": "object"}},
        )
        _require(drift.status == "drifted", "drift detection failed")

        # 5. Historical replay
        events = ev_store.list_events()
        rep = replay_event(
            events[0],
            mode="historical",
            snapshot_store=PolicySnapshotStore(work / "snapshots"),
        )
        _require(rep.replayable, "replay failed")

        # 6. Attack Lab benchmark
        bench = run_benchmark()
        _require(bench.passed_scenarios == bench.total_scenarios, "benchmark failed")

        # 7. Export report
        out_json = work / "report.json"
        ev_store.export_json(out_path=out_json)
        _require(out_json.exists(), "export failed")

        print(
            f"DEMO OK: policy={pv} evidence={verify.checked_events} "
            f"chain_valid={verify.valid} drift={drift.status} "
            f"benchmark={bench.passed_scenarios}/{bench.total_scenarios}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
