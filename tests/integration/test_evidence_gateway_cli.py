from __future__ import annotations

import contextlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from sentinel.core.errors import ExitCode

ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_SERVER = ROOT / "tests" / "fixtures" / "synthetic_mcp_server.py"


def _run(
    args: list[str], *, cwd: Path, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "sentinel.cli.main", *args],
        cwd=cwd,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )


def test_gateway_records_evidence_and_cli_trace_works(tmp_path: Path) -> None:
    _run(["init", "--dir", str(tmp_path)], cwd=tmp_path)
    pol = tmp_path / "policy.yaml"
    pol.write_text(
        """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match: { server: synth, tool: read_file }
""",
        encoding="utf-8",
    )
    stdin_msgs = (
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"api_key":"secret123"}}}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file","arguments":{}}}\n'
    )
    res = _run(
        [
            "serve",
            "--config",
            str(tmp_path / "sentinel.yaml"),
            "--server-id",
            "synth",
            "--",
            sys.executable,
            str(SYNTHETIC_SERVER),
        ],
        cwd=tmp_path,
        stdin_text=stdin_msgs,
    )
    assert res.returncode == ExitCode.OK

    db = tmp_path / ".sentinel" / "evidence.db"
    assert db.exists()
    assert b"secret123" not in db.read_bytes()

    listed = _run(["trace", "list", "--db", str(db), "--json"], cwd=tmp_path)
    assert listed.returncode == ExitCode.OK
    events = json.loads(listed.stdout)["events"]
    assert len(events) == 2

    shown = _run(["trace", "show", events[0]["event_id"], "--db", str(db), "--json"], cwd=tmp_path)
    assert shown.returncode == ExitCode.OK
    assert json.loads(shown.stdout)["tool_name"] == "read_file"

    verified = _run(["trace", "verify", "--db", str(db), "--json"], cwd=tmp_path)
    assert verified.returncode == ExitCode.OK
    assert json.loads(verified.stdout)["valid"] is True

    out_json = tmp_path / "report.json"
    exported = _run(["report", "export", "--db", str(db), "--out", str(out_json)], cwd=tmp_path)
    assert exported.returncode == ExitCode.OK
    assert len(json.loads(out_json.read_text(encoding="utf-8"))) == 2

    # Tamper and verify CLI returns ExitCode.EVIDENCE
    with contextlib.closing(sqlite3.connect(db)) as conn:
        conn.execute("DELETE FROM events WHERE seq = 1")
        conn.commit()
    tampered = _run(["trace", "verify", "--db", str(db)], cwd=tmp_path)
    assert tampered.returncode == ExitCode.EVIDENCE
