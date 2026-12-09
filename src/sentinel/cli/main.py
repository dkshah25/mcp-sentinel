"""Argument parser and entry point for the ``sentinel`` CLI."""

from __future__ import annotations

import argparse
import sys
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path

from sentinel import __version__
from sentinel.cli import commands
from sentinel.core.errors import ExitCode, SentinelError
from sentinel.gateway.framing import DEFAULT_MAX_MESSAGE_BYTES

Handler = Callable[[argparse.Namespace], int]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="MCP Sentinel: policy-as-tests and stdio security gateway for MCP.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Show full tracebacks on unexpected errors.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # sentinel init
    p_init = sub.add_parser("init", help="Initialize config, starter policy, and data dir.")
    p_init.add_argument("--dir", type=Path, default=Path("."), help="Target directory.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files.")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_init.set_defaults(handler=commands.cmd_init)

    # sentinel check
    p_check = sub.add_parser("check", help="Validate configuration and policy.")
    p_check.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_check.add_argument("--policy", type=Path, default=None, help="Path to policy YAML.")
    p_check.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_check.set_defaults(handler=commands.cmd_check)

    # sentinel inspect
    p_inspect = sub.add_parser("inspect", help="Inspect policy version, fingerprint, and rules.")
    p_inspect.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_inspect.add_argument("--policy", type=Path, default=None, help="Path to policy YAML.")
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_inspect.set_defaults(handler=commands.cmd_inspect)

    # sentinel serve
    p_serve = sub.add_parser("serve", help="Run the stdio MCP gateway in front of an upstream.")
    p_serve.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_serve.add_argument("--policy", type=Path, default=None, help="Path to policy YAML.")
    p_serve.add_argument("--server-id", default="default", help="Server ID for policy matching.")
    p_serve.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_MESSAGE_BYTES,
        help="Maximum JSON-RPC message size in bytes.",
    )
    p_serve.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command (prefix with --).",
    )
    p_serve.set_defaults(handler=commands.cmd_serve)

    # sentinel policy ...
    p_policy = sub.add_parser("policy", help="Policy validation, testing, and diffing.")
    policy_sub = p_policy.add_subparsers(dest="policy_command", required=True)

    p_pval = policy_sub.add_parser("validate", help="Validate and lint a policy YAML file.")
    p_pval.add_argument("policy", type=Path, help="Path to policy YAML.")
    p_pval.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_pval.set_defaults(handler=commands.cmd_policy_validate)

    p_ptest = policy_sub.add_parser("test", help="Run a YAML test suite against a policy.")
    p_ptest.add_argument("policy", type=Path, help="Path to policy YAML.")
    p_ptest.add_argument("suite", type=Path, help="Path to test suite YAML.")
    p_ptest.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ptest.set_defaults(handler=commands.cmd_policy_test)

    p_pdiff = policy_sub.add_parser("diff", help="Diff two policies and optional test suite.")
    p_pdiff.add_argument("old_policy", type=Path, help="Path to old policy YAML.")
    p_pdiff.add_argument("new_policy", type=Path, help="Path to new policy YAML.")
    p_pdiff.add_argument("--suite", type=Path, default=None, help="Optional shared test suite.")
    p_pdiff.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_pdiff.set_defaults(handler=commands.cmd_policy_diff)

    # sentinel trace ...
    p_trace = sub.add_parser("trace", help="Inspect and verify recorded evidence traces.")
    trace_sub = p_trace.add_subparsers(dest="trace_command", required=True)

    p_tlist = trace_sub.add_parser("list", help="List recorded evidence events.")
    p_tlist.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_tlist.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_tlist.add_argument("--tool", default=None, help="Filter by tool name.")
    p_tlist.add_argument(
        "--decision",
        choices=["allow", "deny", "require_approval"],
        default=None,
        help="Filter by decision.",
    )
    p_tlist.add_argument("--request-id", default=None, help="Filter by request ID.")
    p_tlist.add_argument("--limit", type=int, default=50, help="Maximum events to return.")
    p_tlist.add_argument("--offset", type=int, default=0, help="Pagination offset.")
    p_tlist.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_tlist.set_defaults(handler=commands.cmd_trace_list)

    p_tshow = trace_sub.add_parser("show", help="Show a single evidence event.")
    p_tshow.add_argument("event_id", help="Event ID to display.")
    p_tshow.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_tshow.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_tshow.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_tshow.set_defaults(handler=commands.cmd_trace_show)

    p_tverify = trace_sub.add_parser("verify", help="Verify evidence hash-chain integrity.")
    p_tverify.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_tverify.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_tverify.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_tverify.set_defaults(handler=commands.cmd_trace_verify)

    # sentinel report ...
    p_report = sub.add_parser("report", help="Export evidence reports.")
    report_sub = p_report.add_subparsers(dest="report_command", required=True)

    p_rexport = report_sub.add_parser("export", help="Export evidence events as JSON.")
    p_rexport.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_rexport.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_rexport.add_argument("--out", type=Path, default=None, help="Output JSON file path.")
    p_rexport.add_argument("--tool", default=None, help="Filter by tool name.")
    p_rexport.add_argument(
        "--decision",
        choices=["allow", "deny", "require_approval"],
        default=None,
        help="Filter by decision.",
    )
    p_rexport.set_defaults(handler=commands.cmd_report_export)

    # sentinel identity ...
    p_id = sub.add_parser("identity", help="Inspect and trust observed tool identities.")
    id_sub = p_id.add_subparsers(dest="identity_command", required=True)

    p_ilist = id_sub.add_parser("list", help="List observed tool identities.")
    p_ilist.add_argument("--db", type=Path, default=None, help="Path to identity.db.")
    p_ilist.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_ilist.add_argument("--server-id", default=None, help="Filter by server ID.")
    p_ilist.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ilist.set_defaults(handler=commands.cmd_identity_list)

    p_iinsp = id_sub.add_parser("inspect", help="Inspect a tool identity.")
    p_iinsp.add_argument("tool", help="Tool name.")
    p_iinsp.add_argument("--server-id", default="default", help="Server ID.")
    p_iinsp.add_argument("--db", type=Path, default=None, help="Path to identity.db.")
    p_iinsp.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_iinsp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_iinsp.set_defaults(handler=commands.cmd_identity_inspect)

    p_itrust = id_sub.add_parser("trust", help="Explicitly trust an observed tool.")
    p_itrust.add_argument("tool", help="Tool name.")
    p_itrust.add_argument("--server-id", default="default", help="Server ID.")
    p_itrust.add_argument("--db", type=Path, default=None, help="Path to identity.db.")
    p_itrust.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_itrust.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_itrust.set_defaults(handler=commands.cmd_identity_trust)

    p_iver = id_sub.add_parser("verify", help="Verify all observed tools match trusted baselines.")
    p_iver.add_argument("--db", type=Path, default=None, help="Path to identity.db.")
    p_iver.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_iver.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_iver.set_defaults(handler=commands.cmd_identity_verify)

    # sentinel approval ...
    p_app = sub.add_parser("approval", help="List and inspect single-use approvals.")
    app_sub = p_app.add_subparsers(dest="approval_command", required=True)

    p_alist = app_sub.add_parser("list", help="List approvals.")
    p_alist.add_argument("--db", type=Path, default=None, help="Path to approvals.db.")
    p_alist.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_alist.add_argument(
        "--status",
        choices=["pending", "consumed", "expired"],
        default=None,
        help="Filter by status.",
    )
    p_alist.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_alist.set_defaults(handler=commands.cmd_approval_list)

    p_ainsp = app_sub.add_parser("inspect", help="Inspect a single approval.")
    p_ainsp.add_argument("approval_id", help="Approval ID.")
    p_ainsp.add_argument("--db", type=Path, default=None, help="Path to approvals.db.")
    p_ainsp.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_ainsp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ainsp.set_defaults(handler=commands.cmd_approval_inspect)

    # sentinel attack ...
    p_atk = sub.add_parser("attack", help="Run Attack Lab scenarios and security benchmarks.")
    atk_sub = p_atk.add_subparsers(dest="attack_command", required=True)

    p_atk_list = atk_sub.add_parser("list", help="List built-in Attack Lab scenarios.")
    p_atk_list.add_argument("--category", default=None, help="Filter by category.")
    p_atk_list.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_atk_list.set_defaults(handler=commands.cmd_attack_list)

    p_atk_insp = atk_sub.add_parser("inspect", help="Inspect a single scenario.")
    p_atk_insp.add_argument("scenario_id", help="Scenario ID.")
    p_atk_insp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_atk_insp.set_defaults(handler=commands.cmd_attack_inspect)

    p_atk_run = atk_sub.add_parser("run", help="Execute Attack Lab scenarios.")
    p_atk_run.add_argument("--category", default=None, help="Filter by category.")
    p_atk_run.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_atk_run.set_defaults(handler=commands.cmd_attack_run)

    p_atk_bench = atk_sub.add_parser("benchmark", help="Run full benchmark and compute metrics.")
    p_atk_bench.add_argument("--out-dir", type=Path, default=None, help="Write JSON/MD reports.")
    p_atk_bench.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_atk_bench.set_defaults(handler=commands.cmd_attack_benchmark)

    p_atk_mut = atk_sub.add_parser("mutations", help="Run policy mutation tests on scenarios.")
    p_atk_mut.add_argument("--scenario-id", default=None, help="Filter by scenario ID.")
    p_atk_mut.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_atk_mut.set_defaults(handler=commands.cmd_attack_mutations)

    p_atk_rep = atk_sub.add_parser("report", help="Generate JSON and Markdown benchmark reports.")
    p_atk_rep.add_argument(
        "--out-dir", type=Path, default=Path("docs/benchmarks"), help="Output dir."
    )
    p_atk_rep.set_defaults(handler=commands.cmd_attack_report)

    # sentinel replay ...
    p_rep = sub.add_parser("replay", help="Deterministic read-only policy replay.")
    rep_sub = p_rep.add_subparsers(dest="replay_command", required=True)

    p_rlist = rep_sub.add_parser("list", help="List replayable evidence events.")
    p_rlist.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_rlist.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_rlist.add_argument("--limit", type=int, default=50, help="Maximum events.")
    p_rlist.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rlist.set_defaults(handler=commands.cmd_replay_list)

    p_rinsp = rep_sub.add_parser("inspect", help="Inspect reconstructed replay input.")
    p_rinsp.add_argument("event_id", help="Event ID.")
    p_rinsp.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_rinsp.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_rinsp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rinsp.set_defaults(handler=commands.cmd_replay_inspect)

    p_rrun = rep_sub.add_parser("run", help="Replay event against historical or snapshot policy.")
    p_rrun.add_argument("event_id", help="Event ID.")
    p_rrun.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_rrun.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_rrun.add_argument("--snapshots-dir", type=Path, default=None, help="Policy snapshots dir.")
    p_rrun.add_argument("--policy", type=Path, default=None, help="Explicit snapshot policy.")
    p_rrun.add_argument("--out-dir", type=Path, default=None, help="Write JSON/MD reports.")
    p_rrun.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rrun.set_defaults(handler=commands.cmd_replay_run)

    p_rcmp = rep_sub.add_parser("compare", help="Compare historical event against current policy.")
    p_rcmp.add_argument("event_id", help="Event ID.")
    p_rcmp.add_argument("--policy", type=Path, required=True, help="Current policy YAML.")
    p_rcmp.add_argument("--db", type=Path, default=None, help="Path to evidence.db.")
    p_rcmp.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_rcmp.add_argument("--out-dir", type=Path, default=None, help="Write JSON/MD reports.")
    p_rcmp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rcmp.set_defaults(handler=commands.cmd_replay_compare)

    p_rrep = rep_sub.add_parser("report", help="Print a saved Markdown replay report.")
    p_rrep.add_argument("run_id", help="Replay run ID.")
    p_rrep.add_argument("--out-dir", type=Path, default=Path("."), help="Reports directory.")
    p_rrep.set_defaults(handler=commands.cmd_replay_report)

    # sentinel api
    p_api = sub.add_parser("api", help="Start the local-only FastAPI security console backend.")
    p_api.add_argument("--config", type=Path, default=None, help="Path to sentinel.yaml.")
    p_api.add_argument("--host", default=None, help="Bind host (default from config: 127.0.0.1).")
    p_api.add_argument("--port", type=int, default=None, help="Bind port (default: 8765).")
    p_api.set_defaults(handler=commands.cmd_api)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler: Handler = args.handler
    try:
        return handler(args)
    except SentinelError as exc:
        sys.stderr.write(f"error [{exc.code}]: {exc.message}\n")
        return int(exc.exit_code)
    except Exception as exc:
        if getattr(args, "debug", False):
            traceback.print_exc(file=sys.stderr)
        else:
            sys.stderr.write(f"error: {type(exc).__name__}: {exc}\n")
        return int(ExitCode.FAILURE)


if __name__ == "__main__":
    raise SystemExit(main())
