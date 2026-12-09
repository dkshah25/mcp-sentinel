"""SQLite-backed atomic single-use approval store."""

from __future__ import annotations

import contextlib
import secrets
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sentinel.approvals.models import ApprovalRecord, ApprovalStatus
from sentinel.core.canonical import hash_json
from sentinel.core.errors import ApprovalError

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_hash TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);
"""


def _default_clock() -> datetime:
    return datetime.now(UTC)


class ApprovalStore:
    """Atomic, single-use, expiring approval store backed by SQLite."""

    def __init__(
        self,
        db_path: Path,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.db_path = db_path
        self._clock = clock or _default_clock
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            return conn
        except sqlite3.Error:
            conn.close()
            raise

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            conn.executescript(_SCHEMA_SQL)

    def _now(self) -> datetime:
        dt = self._clock()
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)

    def _row_to_record(self, row: tuple[Any, ...], now_iso: str) -> ApprovalRecord:
        consumed_at = str(row[7]) if row[7] is not None else None
        expires_at = str(row[6])
        status: ApprovalStatus
        if consumed_at is not None:
            status = "consumed"
        elif expires_at <= now_iso:
            status = "expired"
        else:
            status = "pending"
        return ApprovalRecord(
            approval_id=str(row[0]),
            server_id=str(row[1]),
            tool_name=str(row[2]),
            arguments_hash=str(row[3]),
            policy_version=str(row[4]),
            created_at=str(row[5]),
            expires_at=expires_at,
            consumed_at=consumed_at,
            status=status,
        )

    def issue(
        self,
        *,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        policy_version: str,
        ttl_seconds: int = 300,
    ) -> ApprovalRecord:
        """Issue a new single-use approval bound to exact call + arguments + policy."""
        now = self._now()
        expires = now + timedelta(seconds=ttl_seconds)
        approval_id = secrets.token_urlsafe(24)
        args_hash = hash_json(arguments)
        now_iso = now.isoformat()
        exp_iso = expires.isoformat()

        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, server_id, tool_name, arguments_hash,
                    policy_version, created_at, expires_at, consumed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (approval_id, server_id, tool_name, args_hash, policy_version, now_iso, exp_iso),
            )
            conn.execute("COMMIT")

        return ApprovalRecord(
            approval_id=approval_id,
            server_id=server_id,
            tool_name=tool_name,
            arguments_hash=args_hash,
            policy_version=policy_version,
            created_at=now_iso,
            expires_at=exp_iso,
            consumed_at=None,
            status="pending",
        )

    def consume(
        self,
        approval_id: str,
        *,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        policy_version: str,
    ) -> ApprovalRecord:
        """Atomically validate and consume an approval.

        Rejects unknown, expired, already consumed, or mismatched approvals.
        """
        now_iso = self._now().isoformat()
        args_hash = hash_json(arguments)

        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE approvals
                SET consumed_at = ?
                WHERE approval_id = ?
                  AND consumed_at IS NULL
                  AND server_id = ?
                  AND tool_name = ?
                  AND arguments_hash = ?
                  AND policy_version = ?
                  AND expires_at > ?
                """,
                (
                    now_iso,
                    approval_id,
                    server_id,
                    tool_name,
                    args_hash,
                    policy_version,
                    now_iso,
                ),
            )
            if cur.rowcount == 1:
                row = conn.execute(
                    "SELECT approval_id, server_id, tool_name, arguments_hash, "
                    "policy_version, created_at, expires_at, consumed_at "
                    "FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                conn.execute("COMMIT")
                if row is None:
                    raise ApprovalError("approval record missing after update")
                return self._row_to_record(row, now_iso)

            row = conn.execute(
                "SELECT approval_id, server_id, tool_name, arguments_hash, "
                "policy_version, created_at, expires_at, consumed_at "
                "FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            conn.execute("ROLLBACK")

        if row is None:
            raise ApprovalError("unknown approval_id")
        if row[7] is not None:
            raise ApprovalError("approval already consumed (replay rejected)")
        if str(row[6]) <= now_iso:
            raise ApprovalError("approval expired")
        if str(row[1]) != server_id:
            raise ApprovalError("approval server_id mismatch")
        if str(row[2]) != tool_name:
            raise ApprovalError("approval tool_name mismatch")
        if str(row[3]) != args_hash:
            raise ApprovalError("approval arguments_hash mismatch")
        if str(row[4]) != policy_version:
            raise ApprovalError("approval policy_version mismatch")
        raise ApprovalError("approval validation failed")

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch an approval record by ID."""
        now_iso = self._now().isoformat()
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT approval_id, server_id, tool_name, arguments_hash, "
                "policy_version, created_at, expires_at, consumed_at "
                "FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_record(row, now_iso) if row is not None else None

    def list_approvals(self, *, status: ApprovalStatus | None = None) -> list[ApprovalRecord]:
        """List approval records, optionally filtered by status."""
        now_iso = self._now().isoformat()
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT approval_id, server_id, tool_name, arguments_hash, "
                "policy_version, created_at, expires_at, consumed_at "
                "FROM approvals ORDER BY created_at DESC"
            ).fetchall()
        records = [self._row_to_record(r, now_iso) for r in rows]
        if status is not None:
            records = [r for r in records if r.status == status]
        return records
