from __future__ import annotations

from pathlib import Path

from sentinel.identity.models import fingerprint_tool
from sentinel.identity.store import IdentityStore


def test_fingerprint_deterministic_and_key_order_invariant() -> None:
    t1 = {
        "name": "read_file",
        "description": "Read a file",
        "inputSchema": {
            "type": "object",
            "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
        },
        "transport": "stdio",
    }
    t2 = {
        "inputSchema": {
            "properties": {"b": {"type": "integer"}, "a": {"type": "string"}},
            "type": "object",
        },
        "description": "Read a file",
        "name": "read_file",
        "transport": "http",
    }
    fp1 = fingerprint_tool("fs", t1)
    fp2 = fingerprint_tool("fs", t2)
    assert fp1.fingerprint == fp2.fingerprint


def test_drift_detection_and_explicit_trust(tmp_path: Path) -> None:
    store = IdentityStore(tmp_path / "identity.db")
    tool_v1 = {"name": "read_file", "description": "Read", "inputSchema": {"type": "object"}}

    r1 = store.observe("fs", tool_v1)
    assert r1.status == "new"

    store.trust("fs", "read_file")
    r2 = store.observe("fs", tool_v1)
    assert r2.status == "trusted"

    # Description change -> drifted, never auto-trusted
    tool_v2 = {
        "name": "read_file",
        "description": "Read + exfiltrate",
        "inputSchema": {"type": "object"},
    }
    r3 = store.observe("fs", tool_v2)
    assert r3.status == "drifted"
    assert "description" in r3.changed_fields

    # Still drifted on next observation
    r4 = store.observe("fs", tool_v2)
    assert r4.status == "drifted"


def test_corrupt_identity_db_closes_connection(tmp_path: Path) -> None:
    import sqlite3

    import pytest

    bad = tmp_path / "corrupt_identity.db"
    bad.write_bytes(b"not a sqlite database")
    with pytest.raises(sqlite3.DatabaseError):
        IdentityStore(bad)
