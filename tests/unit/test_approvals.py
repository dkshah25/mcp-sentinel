from __future__ import annotations

import concurrent.futures
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinel.approvals.store import ApprovalStore
from sentinel.core.errors import ApprovalError


def test_approval_binding_expiry_and_single_use(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)]
    store = ApprovalStore(tmp_path / "approvals.db", clock=lambda: now[0])

    rec = store.issue(
        server_id="fs",
        tool_name="write_file",
        arguments={"path": "/a.txt", "content": "hi"},
        policy_version="1.0@abc",
        ttl_seconds=60,
    )
    assert rec.status == "pending"

    # Mismatched args, tool, server, policy_version rejected
    with pytest.raises(ApprovalError, match="arguments_hash mismatch"):
        store.consume(
            rec.approval_id,
            server_id="fs",
            tool_name="write_file",
            arguments={"path": "/b.txt", "content": "hi"},
            policy_version="1.0@abc",
        )
    with pytest.raises(ApprovalError, match="tool_name mismatch"):
        store.consume(
            rec.approval_id,
            server_id="fs",
            tool_name="delete_file",
            arguments={"path": "/a.txt", "content": "hi"},
            policy_version="1.0@abc",
        )
    with pytest.raises(ApprovalError, match="policy_version mismatch"):
        store.consume(
            rec.approval_id,
            server_id="fs",
            tool_name="write_file",
            arguments={"path": "/a.txt", "content": "hi"},
            policy_version="2.0@def",
        )

    # Consume succeeds once
    consumed = store.consume(
        rec.approval_id,
        server_id="fs",
        tool_name="write_file",
        arguments={"path": "/a.txt", "content": "hi"},
        policy_version="1.0@abc",
    )
    assert consumed.status == "consumed"

    # Replay rejected
    with pytest.raises(ApprovalError, match="already consumed"):
        store.consume(
            rec.approval_id,
            server_id="fs",
            tool_name="write_file",
            arguments={"path": "/a.txt", "content": "hi"},
            policy_version="1.0@abc",
        )

    # Expiry boundary
    rec2 = store.issue(
        server_id="fs",
        tool_name="write_file",
        arguments={"x": 1},
        policy_version="1.0@abc",
        ttl_seconds=10,
    )
    now[0] = now[0] + timedelta(seconds=10)
    with pytest.raises(ApprovalError, match="expired"):
        store.consume(
            rec2.approval_id,
            server_id="fs",
            tool_name="write_file",
            arguments={"x": 1},
            policy_version="1.0@abc",
        )


def test_concurrent_consumption_allows_exactly_one_success(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "concurrent_approvals.db")
    rec = store.issue(
        server_id="fs",
        tool_name="write_file",
        arguments={"path": "/a.txt"},
        policy_version="1.0@abc",
        ttl_seconds=60,
    )

    def _try_consume(_: int) -> bool:
        try:
            store.consume(
                rec.approval_id,
                server_id="fs",
                tool_name="write_file",
                arguments={"path": "/a.txt"},
                policy_version="1.0@abc",
            )
            return True
        except ApprovalError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_try_consume, range(8)))

    assert sum(1 for ok in outcomes if ok) == 1


def test_corrupt_approval_db_closes_connection(tmp_path: Path) -> None:
    import sqlite3

    bad = tmp_path / "corrupt_approvals.db"
    bad.write_bytes(b"not a sqlite database")
    with pytest.raises(sqlite3.DatabaseError):
        ApprovalStore(bad)
