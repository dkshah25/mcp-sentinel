from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel.core.errors import ExitCode

ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC_SERVER = ROOT / "tests" / "fixtures" / "synthetic_mcp_server.py"
EXAMPLES = ROOT / "policies" / "examples"


def _sentinel_cmd() -> list[str]:
    exe = shutil.which("sentinel")
    if exe is not None:
        return [exe]
    scripts_exe = Path(sys.executable).parent / "sentinel.exe"
    if scripts_exe.exists():
        return [str(scripts_exe)]
    return [sys.executable, "-m", "sentinel.cli.main"]


def _run(
    args: list[str], *, cwd: Path | None = None, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [*_sentinel_cmd(), *args],
        cwd=cwd,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )


@pytest.mark.parametrize(
    "args",
    [
        ["--help"],
        ["init", "--help"],
        ["check", "--help"],
        ["inspect", "--help"],
        ["serve", "--help"],
        ["policy", "--help"],
        ["policy", "validate", "--help"],
        ["policy", "test", "--help"],
        ["policy", "diff", "--help"],
    ],
)
def test_cli_help_succeeds(args: list[str]) -> None:
    res = _run(args)
    assert res.returncode == ExitCode.OK
    assert "usage:" in res.stdout.lower()


def test_init_and_no_accidental_overwrite(tmp_path: Path) -> None:
    res = _run(["init", "--dir", str(tmp_path), "--json"])
    assert res.returncode == ExitCode.OK
    data = json.loads(res.stdout)
    assert len(data["created"]) == 3
    assert (tmp_path / "sentinel.yaml").exists()
    assert (tmp_path / "policy.yaml").exists()
    assert (tmp_path / ".sentinel").is_dir()

    # Refuses overwrite without --force
    res2 = _run(["init", "--dir", str(tmp_path)])
    assert res2.returncode == ExitCode.CONFIG
    assert "refusing to overwrite" in res2.stderr

    # Allows overwrite with --force
    res3 = _run(["init", "--dir", str(tmp_path), "--force"])
    assert res3.returncode == ExitCode.OK


def test_check_and_inspect(tmp_path: Path) -> None:
    _run(["init", "--dir", str(tmp_path)])

    res = _run(["check", "--config", str(tmp_path / "sentinel.yaml"), "--json"], cwd=tmp_path)
    assert res.returncode == ExitCode.OK
    assert json.loads(res.stdout)["valid"] is True

    insp = _run(["inspect", "--policy", str(tmp_path / "policy.yaml"), "--json"])
    assert insp.returncode == ExitCode.OK
    insp_data = json.loads(insp.stdout)
    assert insp_data["default"] == "deny"
    assert len(insp_data["rules"]) == 1

    # Invalid config
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("fail_closed: false\n", encoding="utf-8")
    res_bad = _run(["check", "--config", str(bad_cfg), "--policy", str(tmp_path / "policy.yaml")])
    assert res_bad.returncode == ExitCode.CONFIG


def test_policy_validate_test_and_diff(tmp_path: Path) -> None:
    pol = EXAMPLES / "filesystem-readonly.yaml"
    suite = EXAMPLES / "filesystem-readonly.tests.yaml"

    val = _run(["policy", "validate", str(pol), "--json"])
    assert val.returncode == ExitCode.OK
    assert json.loads(val.stdout)["valid"] is True

    # Malformed YAML
    bad_pol = tmp_path / "bad_policy.yaml"
    bad_pol.write_text("rules: [\n", encoding="utf-8")
    val_bad = _run(["policy", "validate", str(bad_pol)])
    assert val_bad.returncode == ExitCode.POLICY_INVALID

    # Passing suite
    test_ok = _run(["policy", "test", str(pol), str(suite), "--json"])
    assert test_ok.returncode == ExitCode.OK
    assert json.loads(test_ok.stdout)["failed"] == 0

    # Failing suite
    fail_suite = tmp_path / "fail.tests.yaml"
    fail_suite.write_text(
        "cases:\n  - name: fail\n    call: { server: filesystem, tool: write_file }\n    expect: { decision: allow }\n",
        encoding="utf-8",
    )
    test_fail = _run(["policy", "test", str(pol), str(fail_suite)])
    assert test_fail.returncode == ExitCode.POLICY_TEST_FAILED

    # Diff
    other_pol = EXAMPLES / "developer-workspace.yaml"
    diff_res = _run(["policy", "diff", str(pol), str(other_pol), "--json"])
    assert diff_res.returncode == ExitCode.OK
    diff_data = json.loads(diff_res.stdout)
    assert diff_data["added_rules"]


def test_serve_gateway_stdout_separation_and_mediation(tmp_path: Path) -> None:
    pol = tmp_path / "pol.yaml"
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
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_file","arguments":{}}}\n'
    )
    res = _run(
        [
            "serve",
            "--policy",
            str(pol),
            "--server-id",
            "synth",
            "--",
            sys.executable,
            str(SYNTHETIC_SERVER),
        ],
        stdin_text=stdin_msgs,
    )
    assert res.returncode == ExitCode.OK
    lines = [line for line in res.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    msgs = [json.loads(line) for line in lines]
    by_id = {m["id"]: m for m in msgs}
    assert by_id[1]["result"]["content"][0]["text"] == "ok:read_file"
    assert by_id[2]["error"]["code"] == -32001
    # Diagnostics/logs go to stderr, never stdout
    assert "synthetic server started" in res.stderr
