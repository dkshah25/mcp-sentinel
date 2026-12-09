"""SQLite-backed tool identity baseline and drift detection store."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel.core.errors import SentinelError
from sentinel.identity.models import DriftReport, ToolFingerprint, fingerprint_tool

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tool_identities (
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    observed_json TEXT NOT NULL,
    observed_fingerprint TEXT NOT NULL,
    trusted_json TEXT,
    trusted_fingerprint TEXT,
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    trusted_at TEXT,
    PRIMARY KEY (server_id, tool_name)
);
"""


class IdentityRecord(BaseModel):
    """Stored identity state for a single (server_id, tool_name) pair."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    tool_name: str
    observed_fingerprint: str
    trusted_fingerprint: str | None = None
    first_observed_at: str
    last_observed_at: str
    trusted_at: str | None = None


class IdentityStore:
    """Persistent store for observed and explicitly trusted tool fingerprints."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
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

    def observe(self, server_id: str, raw_tool: dict[str, Any]) -> DriftReport:
        """Record an observed tool definition and compare against its trusted baseline."""
        fp = fingerprint_tool(server_id, raw_tool)
        now = datetime.now(UTC).isoformat()
        obs_json = fp.model_dump_json()

        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT trusted_json, trusted_fingerprint
                FROM tool_identities
                WHERE server_id = ? AND tool_name = ?
                """,
                (server_id, fp.tool_name),
            ).fetchone()

            if row is None:
                conn.execute(
                    """
                    INSERT INTO tool_identities (
                        server_id, tool_name, observed_json, observed_fingerprint,
                        first_observed_at, last_observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (server_id, fp.tool_name, obs_json, fp.fingerprint, now, now),
                )
                conn.execute("COMMIT")
                return DriftReport(
                    server_id=server_id,
                    tool_name=fp.tool_name,
                    status="new",
                    trusted_fingerprint=None,
                    observed_fingerprint=fp.fingerprint,
                    explanation=(
                        f"Tool {server_id}/{fp.tool_name} observed for the first time (untrusted)."
                    ),
                )

            trusted_json, trusted_fp = row[0], row[1]
            conn.execute(
                """
                UPDATE tool_identities
                SET observed_json = ?, observed_fingerprint = ?, last_observed_at = ?
                WHERE server_id = ? AND tool_name = ?
                """,
                (obs_json, fp.fingerprint, now, server_id, fp.tool_name),
            )
            conn.execute("COMMIT")

        if trusted_fp is None:
            return DriftReport(
                server_id=server_id,
                tool_name=fp.tool_name,
                status="new",
                trusted_fingerprint=None,
                observed_fingerprint=fp.fingerprint,
                explanation=f"Tool {server_id}/{fp.tool_name} has not been explicitly trusted yet.",
            )

        if trusted_fp == fp.fingerprint:
            return DriftReport(
                server_id=server_id,
                tool_name=fp.tool_name,
                status="trusted",
                trusted_fingerprint=str(trusted_fp),
                observed_fingerprint=fp.fingerprint,
                explanation=f"Tool {server_id}/{fp.tool_name} matches trusted baseline.",
            )

        changed: list[str] = []
        if trusted_json is not None:
            old_data = json.loads(str(trusted_json))
            new_data = fp.model_dump(mode="json")
            for field in ("description", "input_schema", "annotations"):
                if old_data.get(field) != new_data.get(field):
                    changed.append(field)

        return DriftReport(
            server_id=server_id,
            tool_name=fp.tool_name,
            status="drifted",
            trusted_fingerprint=str(trusted_fp),
            observed_fingerprint=fp.fingerprint,
            changed_fields=changed,
            explanation=(
                f"Tool {server_id}/{fp.tool_name} definition changed "
                f"(fields: {', '.join(changed) or 'unknown'})."
            ),
        )

    def trust(self, server_id: str, tool_name: str) -> ToolFingerprint:
        """Explicitly promote the currently observed tool definition to trusted."""
        now = datetime.now(UTC).isoformat()
        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT observed_json, observed_fingerprint FROM tool_identities "
                "WHERE server_id = ? AND tool_name = ?",
                (server_id, tool_name),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise SentinelError(f"tool {server_id}/{tool_name} has not been observed yet")
            conn.execute(
                """
                UPDATE tool_identities
                SET trusted_json = ?, trusted_fingerprint = ?, trusted_at = ?
                WHERE server_id = ? AND tool_name = ?
                """,
                (row[0], row[1], now, server_id, tool_name),
            )
            conn.execute("COMMIT")
            return ToolFingerprint.model_validate_json(str(row[0]))

    def list_identities(self, *, server_id: str | None = None) -> list[IdentityRecord]:
        """List all recorded tool identities."""
        with contextlib.closing(self._connect()) as conn:
            if server_id is not None:
                rows = conn.execute(
                    "SELECT server_id, tool_name, observed_fingerprint, trusted_fingerprint, "
                    "first_observed_at, last_observed_at, trusted_at "
                    "FROM tool_identities WHERE server_id = ? ORDER BY server_id, tool_name",
                    (server_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT server_id, tool_name, observed_fingerprint, trusted_fingerprint, "
                    "first_observed_at, last_observed_at, trusted_at "
                    "FROM tool_identities ORDER BY server_id, tool_name"
                ).fetchall()
        return [
            IdentityRecord(
                server_id=str(r[0]),
                tool_name=str(r[1]),
                observed_fingerprint=str(r[2]),
                trusted_fingerprint=str(r[3]) if r[3] is not None else None,
                first_observed_at=str(r[4]),
                last_observed_at=str(r[5]),
                trusted_at=str(r[6]) if r[6] is not None else None,
            )
            for r in rows
        ]

    def get_identity(self, server_id: str, tool_name: str) -> IdentityRecord | None:
        """Fetch a single tool identity record."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT server_id, tool_name, observed_fingerprint, trusted_fingerprint, "
                "first_observed_at, last_observed_at, trusted_at "
                "FROM tool_identities WHERE server_id = ? AND tool_name = ?",
                (server_id, tool_name),
            ).fetchone()
        if row is None:
            return None
        return IdentityRecord(
            server_id=str(row[0]),
            tool_name=str(row[1]),
            observed_fingerprint=str(row[2]),
            trusted_fingerprint=str(row[3]) if row[3] is not None else None,
            first_observed_at=str(row[4]),
            last_observed_at=str(row[5]),
            trusted_at=str(row[6]) if row[6] is not None else None,
        )
