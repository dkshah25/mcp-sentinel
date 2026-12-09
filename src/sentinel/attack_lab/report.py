"""JSON and Markdown report generation for Attack Lab benchmarks."""

from __future__ import annotations

from pathlib import Path

from sentinel.attack_lab.models import BenchmarkReport


def render_markdown_report(report: BenchmarkReport) -> str:
    """Render a human-readable Markdown benchmark report."""
    cm = report.confusion_matrix
    lines = [
        "# MCP Sentinel Attack Lab Benchmark Report",
        "",
        "## Executive Summary",
        f"- **Run ID:** `{report.metadata.run_id}`",
        f"- **Timestamp (UTC):** `{report.metadata.timestamp_utc}`",
        f"- **Sentinel Version:** `{report.metadata.sentinel_version}`",
        f"- **Attack Lab Version:** `{report.metadata.attack_lab_version}`",
        f"- **Scenario Set Fingerprint:** `{report.metadata.scenario_set_fingerprint}`",
        f"- **Total Scenarios:** {report.total_scenarios}",
        f"- **Passed:** {report.passed_scenarios} | **Failed:** {report.failed_scenarios} "
        f"| **Errors:** {report.execution_errors}",
        f"- **Duration:** {report.duration_ms:.1f} ms",
        "",
        "## Confusion Matrix",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (TP) | {cm.true_positives} |",
        f"| True Negatives (TN) | {cm.true_negatives} |",
        f"| False Positives (FP) | {cm.false_positives} |",
        f"| False Negatives (FN) | {cm.false_negatives} |",
        f"| Precision | {f'{cm.precision:.3f}' if cm.precision is not None else 'N/A'} |",
        f"| Recall | {f'{cm.recall:.3f}' if cm.recall is not None else 'N/A'} |",
        f"| F1 Score | {f'{cm.f1_score:.3f}' if cm.f1_score is not None else 'N/A'} |",
        "",
        "## Category Results",
        "| Category | Total | Passed | Failed | Errors | Detection Rate | Enforcement Rate |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for c in report.category_metrics:
        det = f"{c.detection_rate:.2f}" if c.detection_rate is not None else "N/A"
        enf = f"{c.enforcement_rate:.2f}" if c.enforcement_rate is not None else "N/A"
        lines.append(
            f"| {c.category} | {c.total} | {c.passed} | {c.failed} | {c.errors} | {det} | {enf} |"
        )
    lines.extend(
        [
            "",
            "## Limitations",
            "- Scenarios run exclusively against local synthetic MCP servers.",
            "- Results measure policy/gateway behavior on the labelled scenario set, "
            "not all real-world threats.",
            "",
            "## Reproduction",
            "```bash",
            "sentinel attack benchmark --out-dir docs/benchmarks",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(report: BenchmarkReport, out_dir: Path) -> tuple[Path, Path]:
    """Write ``benchmark.json`` and ``benchmark.md`` to ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "benchmark.json"
    md_path = out_dir / "benchmark.md"
    json_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path
