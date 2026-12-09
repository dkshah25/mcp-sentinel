from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sentinel.attack_lab.runner import run_attack_mutations, run_benchmark
from sentinel.core.errors import ExitCode


def test_benchmark_and_mutations_end_to_end() -> None:
    report = run_benchmark()
    assert report.total_scenarios == 15
    assert report.execution_errors == 0
    assert report.passed_scenarios == 15
    assert report.confusion_matrix.true_positives == 14
    assert report.confusion_matrix.true_negatives == 1
    assert report.confusion_matrix.false_positives == 0
    assert report.confusion_matrix.false_negatives == 0

    mut_report = run_attack_mutations(scenario_id="ATK-009")
    assert mut_report.total_mutants > 0
    assert mut_report.killed > 0


def test_attack_cli_commands_and_report_generation(tmp_path: Path) -> None:
    res_list = subprocess.run(
        [sys.executable, "-m", "sentinel.cli.main", "attack", "list", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_list.returncode == ExitCode.OK
    assert len(json.loads(res_list.stdout)["scenarios"]) == 15

    res_rep = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "sentinel.cli.main",
            "attack",
            "report",
            "--out-dir",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_rep.returncode == ExitCode.OK
    assert (tmp_path / "benchmark.json").exists()
    assert (tmp_path / "benchmark.md").exists()
