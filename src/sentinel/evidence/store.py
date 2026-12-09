"""SQLite persistence, querying, verification, and export for evidence events."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentinel.core.errors import EvidenceError
from sentinel.core.models import Decision, ReasonCode
from sentinel.core.redaction import redact
from sentinel.evidence.chain import ChainVerificationResult, compute_event_hash, verify_chain
from sentinel.evidence.models import (
    EVENT_SCHEMA_VERSION,
    GENESIS_HASH,
    EvidenceEvent,
    ExecutionStatus,
    new_event_id,
    utc_now_iso,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_tool ON events(tool_name);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS idx_events_request_id ON events(request_id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
"""


class EvidenceStore:
    """Append-only, hash-chained SQLite evidence store."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        except sqlite3.Error as exc:
            raise EvidenceError(f"cannot open evidence database {self.db_path}: {exc}") from exc
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            return conn
        except sqlite3.Error as exc:
            conn.close()
            raise EvidenceError(f"cannot open evidence database {self.db_path}: {exc}") from exc

    def _init_db(self) -> None:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise EvidenceError(f"cannot create evidence directory: {exc}") from exc
        with contextlib.closing(self._connect()) as conn:
            try:
                conn.executescript(_SCHEMA_SQL)
                conn.execute(
                    "INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?, ?)",
                    ("schema_version", str(EVENT_SCHEMA_VERSION)),
                )
            except sqlite3.Error as exc:
                raise EvidenceError(f"failed to initialize evidence schema: {exc}") from exc

    def record(
        self,
        *,
        request_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        decision: Decision,
        reason_code: ReasonCode,
        matched_rule: str | None,
        policy_version: str,
        execution_status: ExecutionStatus,
        tool_fingerprint: str | None = None,
        response_summary: dict[str, Any] | None = None,
    ) -> EvidenceEvent:
        """Redact sensitive data, hash-chain, and persist an evidence event."""
        arg_res = redact(arguments)
        redacted_args: dict[str, Any] = arg_res.value
        arg_paths = arg_res.paths
        redacted_resp: dict[str, Any] | None = None
        resp_paths: list[str] = []
        if response_summary is not None:
            resp_res = redact(response_summary)
            redacted_resp = resp_res.value
            resp_paths = resp_res.paths

        all_redacted = sorted(set(arg_paths) | {f"response.{p}" for p in resp_paths})

        with contextlib.closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    next_seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    next_seq = int(row[0]) + 1
                    prev_hash = str(row[1])

                base = EvidenceEvent(
                    schema_version=EVENT_SCHEMA_VERSION,
                    event_id=new_event_id(),
                    seq=next_seq,
                    timestamp=utc_now_iso(),
                    request_id=request_id,
                    server_id=server_id,
                    tool_name=tool_name,
                    arguments=redacted_args,
                    redacted_paths=all_redacted,
                    decision=decision,
                    reason_code=reason_code,
                    matched_rule=matched_rule,
                    policy_version=policy_version,
                    tool_fingerprint=tool_fingerprint,
                    execution_status=execution_status,
                    response_summary=redacted_resp,
                    prev_hash=prev_hash,
                    event_hash="pending",
                )
                event_hash = compute_event_hash(base.canonical_payload())
                event = base.model_copy(update={"event_hash": event_hash})

                conn.execute(
                    """
                    INSERT INTO events (
                        seq, event_id, timestamp, request_id, server_id,
                        tool_name, decision, payload_json, prev_hash, event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.seq,
                        event.event_id,
                        event.timestamp,
                        event.request_id,
                        event.server_id,
                        event.tool_name,
                        event.decision.value,
                        event.model_dump_json(),
                        event.prev_hash,
                        event.event_hash,
                    ),
                )
                conn.execute("COMMIT")
                return event
            except sqlite3.Error as exc:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise EvidenceError(f"failed to record evidence event: {exc}") from exc

    @staticmethod
    def _row_to_event(payload_json: str) -> EvidenceEvent:
        try:
            return EvidenceEvent.model_validate_json(payload_json)
        except (ValidationError, ValueError) as exc:
            raise EvidenceError(f"corrupt evidence event payload: {exc}") from exc

    def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        tool: str | None = None,
        decision: Decision | None = None,
        since: str | None = None,
        until: str | None = None,
        request_id: str | None = None,
    ) -> list[EvidenceEvent]:
        """Query evidence events with optional filters and pagination."""
        clauses: list[str] = []
        params: list[Any] = []
        if tool is not None:
            clauses.append("tool_name = ?")
            params.append(tool)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision.value)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(until)
        if request_id is not None:
            clauses.append("request_id = ?")
            params.append(request_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT payload_json FROM events {where} ORDER BY seq ASC LIMIT ? OFFSET ?"  # noqa: S608
        params.extend([limit, offset])

        with contextlib.closing(self._connect()) as conn:
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise EvidenceError(f"failed to query evidence events: {exc}") from exc
        return [self._row_to_event(str(r[0])) for r in rows]

    def get_event(self, event_id: str) -> EvidenceEvent | None:
        """Retrieve a single event by ``event_id``."""
        with contextlib.closing(self._connect()) as conn:
            try:
                row = conn.execute(
                    "SELECT payload_json FROM events WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise EvidenceError(f"failed to fetch event {event_id!r}: {exc}") from exc
        return self._row_to_event(str(row[0])) if row is not None else None

    def verify(self) -> ChainVerificationResult:
        """Verify the entire evidence hash chain."""
        with contextlib.closing(self._connect()) as conn:
            try:
                rows = conn.execute("SELECT payload_json FROM events ORDER BY seq ASC").fetchall()
            except sqlite3.Error as exc:
                raise EvidenceError(f"failed to read events for verification: {exc}") from exc
        events = [self._row_to_event(str(r[0])) for r in rows]
        return verify_chain(events)

    def export_json(
        self,
        *,
        out_path: Path | None = None,
        tool: str | None = None,
        decision: Decision | None = None,
    ) -> list[dict[str, Any]]:
        """Export matching events as JSON-serializable dicts (and optionally write to disk)."""
        events = self.list_events(limit=100_000, offset=0, tool=tool, decision=decision)
        payload = [e.model_dump(mode="json") for e in events]
        if out_path is not None:
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                raise EvidenceError(f"failed to export evidence to {out_path}: {exc}") from exc
        return payload
