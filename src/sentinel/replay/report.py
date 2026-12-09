"""JSON and Markdown report generation for deterministic replay."""

from __future__ import annotations

from pathlib import Path

from sentinel.replay.models import ReplayResult


def render_replay_markdown(result: ReplayResult) -> str:
    """Render a human-readable Markdown replay report."""
    lines = [
        f"# MCP Sentinel Replay Report (`{result.run_id}`)",
        "",
        f"- **Timestamp (UTC):** `{result.timestamp_utc}`",
        f"- **Mode:** `{result.mode}`",
        f"- **Replayable:** `{result.replayable}`",
        f"- **Original Event ID:** `{result.input.event_id}`",
        f"- **Tool:** `{result.input.server_id}/{result.input.tool_name}`",
        f"- **Original Decision:** `{result.input.original_decision.value}` "
        f"(rule={result.input.original_matched_rule!r}, "
        f"reason={result.input.original_reason.value})",
        f"- **Original Policy:** `{result.input.original_policy_version}`",
    ]
    if not result.replayable:
        lines.append(f"- **Non-replayable Reason:** {result.non_replayable_reason}")
    else:
        dec_str = result.replayed_decision.value if result.replayed_decision else "N/A"
        reas_str = result.replayed_reason.value if result.replayed_reason else "N/A"
        lines.extend(
            [
                f"- **Replayed Decision:** `{dec_str}` "
                f"(rule={result.replayed_matched_rule!r}, reason={reas_str})",
                f"- **Replay Policy:** `{result.replay_policy_version}`",
            ]
        )
        if result.diff is not None:
            lines.extend(
                [
                    "",
                    "## Decision Diff",
                    f"- **Summary:** {result.diff.change_summary}",
                    f"- **Explanation:** {result.diff.explanation}",
                ]
            )
    if result.missing_inputs:
        lines.extend(
            ["", "## Missing / Redacted Inputs", *[f"- `{m}`" for m in result.missing_inputs]]
        )
    if result.limitations:
        lines.extend(["", "## Limitations", *[f"- {lim}" for lim in result.limitations]])
    lines.append("")
    return "\n".join(lines)


def write_replay_reports(result: ReplayResult, out_dir: Path) -> tuple[Path, Path]:
    """Write ``<run_id>.json`` and ``<run_id>.md`` to ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{result.run_id}.json"
    md_path = out_dir / f"{result.run_id}.md"
    json_path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_replay_markdown(result), encoding="utf-8")
    return json_path, md_path
