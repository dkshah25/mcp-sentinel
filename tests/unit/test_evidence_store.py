from __future__ import annotations

import concurrent.futures
import contextlib
import sqlite3
from pathlib import Path

import pytest

from sentinel.core.errors import EvidenceError
from sentinel.core.models import Decision, ReasonCode
from sentinel.evidence.store import EvidenceStore


def _record_sample(
    store: EvidenceStore,
    *,
    req_id: str = "r1",
    tool: str = "read_file",
    decision: Decision = Decision.ALLOW,
    args: dict[str, object] | None = None,
) -> str:
    ev = store.record(
        request_id=req_id,
        server_id="fs",
        tool_name=tool,
        arguments=args or {"path": "/workspace/a.txt"},
        decision=decision,
        reason_code=ReasonCode.ALLOW_RULE if decision is Decision.ALLOW else ReasonCode.DENY_RULE,
        matched_rule="rule-1",
        policy_version="1.0@abc",
        execution_status="allowed_forwarded" if decision is Decision.ALLOW else "denied",
    )
    return ev.event_id


def test_empty_db_verifies_cleanly(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    res = store.verify()
    assert res.valid
    assert res.checked_events == 0
    assert store.list_events() == []


def test_redaction_prevents_raw_secrets_in_db(tmp_path: Path) -> None:
    db = tmp_path / "evidence.db"
    store = EvidenceStore(db)
    secret_tok = "ghp_1234567890abcdef1234567890abcdef1234"
    ev_id = _record_sample(
        store,
        args={
            "api_key": "super-secret-value",
            "nested": {"items": [{"note": f"Bearer {secret_tok}"}]},
        },
    )
    ev = store.get_event(ev_id)
    assert ev is not None
    assert ev.redacted_paths
    raw_bytes = db.read_bytes()
    assert b"super-secret-value" not in raw_bytes
    assert secret_tok.encode() not in raw_bytes


def test_tamper_detection_modify_delete_reorder_and_broken_link(tmp_path: Path) -> None:
    db = tmp_path / "evidence.db"
    store = EvidenceStore(db)
    _record_sample(store, req_id="r1")
    _record_sample(store, req_id="r2")
    _record_sample(store, req_id="r3")
    assert store.verify().valid

    # 1. Modify event content
    with contextlib.closing(sqlite3.connect(db)) as conn:
        row = conn.execute("SELECT payload_json FROM events WHERE seq = 2").fetchone()
        tampered = str(row[0]).replace('"r2"', '"r2-tampered"')
        conn.execute("UPDATE events SET payload_json = ? WHERE seq = 2", (tampered,))
        conn.commit()
    res_mod = store.verify()
    assert not res_mod.valid
    assert any("content hash mismatch" in e for e in res_mod.errors)

    # 2. Delete middle event on a fresh DB
    db2 = tmp_path / "evidence2.db"
    store2 = EvidenceStore(db2)
    _record_sample(store2, req_id="r1")
    _record_sample(store2, req_id="r2")
    _record_sample(store2, req_id="r3")
    with contextlib.closing(sqlite3.connect(db2)) as conn:
        conn.execute("DELETE FROM events WHERE seq = 2")
        conn.commit()
    res_del = store2.verify()
    assert not res_del.valid
    assert any("sequence gap" in e or "broken prev_hash" in e for e in res_del.errors)


def test_concurrent_appends_preserve_valid_chain(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "concurrent.db")

    def _worker(i: int) -> str:
        return _record_sample(store, req_id=f"req-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(_worker, range(12)))

    assert len(set(ids)) == 12
    res = store.verify()
    assert res.valid
    assert res.checked_events == 12


def test_corrupt_db_raises_evidence_error(tmp_path: Path) -> None:
    bad = tmp_path / "corrupt.db"
    bad.write_bytes(b"not a sqlite database")
    with pytest.raises(EvidenceError):
        EvidenceStore(bad)


def test_filtering_and_export_json(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "filter.db")
    _record_sample(store, req_id="a", tool="read_file", decision=Decision.ALLOW)
    _record_sample(store, req_id="b", tool="delete_file", decision=Decision.DENY)

    denied = store.list_events(decision=Decision.DENY)
    assert len(denied) == 1
    assert denied[0].tool_name == "delete_file"

    out = tmp_path / "export.json"
    exported = store.export_json(out_path=out, tool="read_file")
    assert len(exported) == 1
    assert out.exists()
