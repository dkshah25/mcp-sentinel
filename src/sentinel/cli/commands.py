"""Command handlers for the MCP Sentinel CLI."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from sentinel.approvals.store import ApprovalStore
from sentinel.attack_lab.report import write_reports
from sentinel.attack_lab.runner import run_attack_mutations, run_benchmark
from sentinel.attack_lab.scenarios import builtin_scenarios
from sentinel.core.config import DEFAULT_CONFIG_NAME, SentinelConfig, load_config
from sentinel.core.errors import ApprovalError, ConfigError, EvidenceError, ExitCode, SentinelError
from sentinel.core.logging import configure_logging
from sentinel.core.models import Decision
from sentinel.evidence.store import EvidenceStore
from sentinel.gateway.stdio import StdioGateway
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.identity.store import IdentityStore
from sentinel.policy.diff import diff_policies
from sentinel.policy.loader import (
    lint_policy,
    load_policy,
    policy_fingerprint,
    policy_version_string,
)
from sentinel.policy.testing import load_test_suite, run_policy_tests
from sentinel.replay.engine import event_to_replay_input, replay_event
from sentinel.replay.report import write_replay_reports
from sentinel.replay.snapshots import PolicySnapshotStore

_STARTER_POLICY = """schema_version: 1
version: "1.0.0"
default: deny
rules:
  - id: allow-read-only
    effect: allow
    description: "Allow read-only tool calls by default."
    match:
      server: "*"
      tool:
        - read_file
        - list_directory
"""

_STARTER_CONFIG = """# MCP Sentinel configuration
data_dir: .sentinel
policy_path: policy.yaml
logging:
  level: INFO
  format: json
"""


def _print_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def _resolve_policy_path(
    policy_arg: Path | None,
    config_arg: Path | None,
) -> tuple[SentinelConfig, Path]:
    cfg = load_config(config_arg)
    path = policy_arg or cfg.policy_path
    if path is None:
        raise ConfigError(
            "no policy path specified; pass --policy or set policy_path in sentinel.yaml"
        )
    return cfg, path


def cmd_init(args: argparse.Namespace) -> int:
    target_dir: Path = args.dir
    target_dir.mkdir(parents=True, exist_ok=True)
    config_path = target_dir / DEFAULT_CONFIG_NAME
    policy_path = target_dir / "policy.yaml"
    data_dir = target_dir / ".sentinel"

    if not args.force:
        existing = [p for p in (config_path, policy_path) if p.exists()]
        if existing:
            names = ", ".join(str(p) for p in existing)
            raise ConfigError(f"refusing to overwrite existing file(s): {names} (use --force)")

    data_dir.mkdir(parents=True, exist_ok=True)
    config_path.write_text(_STARTER_CONFIG, encoding="utf-8")
    policy_path.write_text(_STARTER_POLICY, encoding="utf-8")

    created = [str(config_path), str(policy_path), str(data_dir)]
    if args.json:
        _print_json({"created": created})
    else:
        for item in created:
            sys.stdout.write(f"created: {item}\n")
    return ExitCode.OK


def cmd_check(args: argparse.Namespace) -> int:
    cfg, policy_path = _resolve_policy_path(args.policy, args.config)
    policy = load_policy(policy_path)
    warnings = lint_policy(policy)

    if args.json:
        _print_json(
            {
                "valid": True,
                "config_data_dir": str(cfg.data_dir),
                "policy_path": str(policy_path),
                "policy_version": policy_version_string(policy),
                "warnings": warnings,
            }
        )
    else:
        sys.stdout.write(f"config: ok (data_dir={cfg.data_dir})\n")
        sys.stdout.write(f"policy: ok ({policy_version_string(policy)})\n")
        for w in warnings:
            sys.stdout.write(f"warning: {w}\n")
    return ExitCode.OK


def cmd_inspect(args: argparse.Namespace) -> int:
    _, policy_path = _resolve_policy_path(args.policy, args.config)
    policy = load_policy(policy_path)
    version_str = policy_version_string(policy)
    fp = policy_fingerprint(policy)

    if args.json:
        _print_json(
            {
                "policy_path": str(policy_path),
                "version": version_str,
                "fingerprint": fp,
                "default": policy.default.value,
                "rules": [
                    {
                        "id": r.id,
                        "effect": r.effect,
                        "server": r.match.server,
                        "tool": r.match.tool,
                        "log": r.log,
                    }
                    for r in policy.rules
                ],
            }
        )
    else:
        sys.stdout.write(f"Policy: {policy_path}\n")
        sys.stdout.write(f"Version: {version_str}\n")
        sys.stdout.write(f"Fingerprint: {fp}\n")
        sys.stdout.write(f"Default: {policy.default.value}\n")
        sys.stdout.write(f"Rules ({len(policy.rules)}):\n")
        for r in policy.rules:
            sys.stdout.write(
                f"  - {r.id}: effect={r.effect} server={r.match.server!r} tool={r.match.tool!r}\n"
            )
    return ExitCode.OK


def cmd_policy_validate(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    warnings = lint_policy(policy)
    version_str = policy_version_string(policy)
    fp = policy_fingerprint(policy)

    if args.json:
        _print_json(
            {
                "valid": True,
                "version": version_str,
                "fingerprint": fp,
                "warnings": warnings,
            }
        )
    else:
        sys.stdout.write(f"valid: {args.policy} ({version_str})\n")
        for w in warnings:
            sys.stdout.write(f"warning: {w}\n")
    return ExitCode.OK


def cmd_policy_test(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    suite = load_test_suite(args.suite)
    report = run_policy_tests(policy, suite)

    if args.json:
        _print_json(report.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Policy {report.policy_version}: {report.passed}/{report.total} passed\n")
        for res in report.results:
            status = "PASS" if res.passed else "FAIL"
            sys.stdout.write(f"  [{status}] {res.name}\n")
            for mismatch in res.mismatches:
                sys.stdout.write(f"         {mismatch}\n")
    return ExitCode.OK if report.all_passed else ExitCode.POLICY_TEST_FAILED


def cmd_policy_diff(args: argparse.Namespace) -> int:
    old_policy = load_policy(args.old_policy)
    new_policy = load_policy(args.new_policy)
    suite = load_test_suite(args.suite) if args.suite is not None else None
    diff = diff_policies(old_policy, new_policy, suite=suite)

    if args.json:
        _print_json(diff.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Diff: {diff.old_version} -> {diff.new_version}\n")
        if not diff.has_changes:
            sys.stdout.write("No differences.\n")
            return ExitCode.OK
        if diff.default_changed is not None:
            sys.stdout.write(
                f"Default: {diff.default_changed[0].value} -> {diff.default_changed[1].value}\n"
            )
        for rid in diff.added_rules:
            sys.stdout.write(f"  + {rid}\n")
        for rid in diff.removed_rules:
            sys.stdout.write(f"  - {rid}\n")
        for mod in diff.modified_rules:
            sys.stdout.write(
                f"  ~ {mod.rule_id} ({mod.old_effect} -> {mod.new_effect}): "
                f"{', '.join(mod.changed_fields)}\n"
            )
        if diff.decision_diffs:
            sys.stdout.write(f"Decision diffs ({len(diff.decision_diffs)}):\n")
            for dd in diff.decision_diffs:
                sys.stdout.write(
                    f"  * {dd.case_name}: {dd.old_decision.value} -> {dd.new_decision.value}\n"
                )
    return ExitCode.OK


class _StdoutWriter:
    """Async-compatible writer over ``sys.stdout.buffer`` (works on Windows & POSIX)."""

    def write(self, data: bytes) -> None:
        sys.stdout.buffer.write(data)

    async def drain(self) -> None:
        sys.stdout.buffer.flush()


async def _pump_stdin(reader: asyncio.StreamReader) -> None:
    while True:
        line = await asyncio.to_thread(sys.stdin.buffer.readline)
        if not line:
            reader.feed_eof()
            return
        reader.feed_data(line)


async def _run_stdio_gateway(
    policy_path: Path,
    command: list[str],
    *,
    server_id: str,
    max_bytes: int,
    evidence_db: Path,
) -> None:
    policy = load_policy(policy_path)
    PolicySnapshotStore(evidence_db.with_name("snapshots")).save(policy)
    store = EvidenceStore(evidence_db)
    id_store = IdentityStore(evidence_db.with_name("identity.db"))
    app_store = ApprovalStore(evidence_db.with_name("approvals.db"))
    upstream = UpstreamProcess(command, max_message_bytes=max_bytes)
    gateway = StdioGateway(
        policy,
        upstream,
        server_id=server_id,
        max_message_bytes=max_bytes,
        evidence_store=store,
        identity_store=id_store,
        approval_store=app_store,
    )

    reader = asyncio.StreamReader()
    pump = asyncio.create_task(_pump_stdin(reader))
    writer = _StdoutWriter()
    try:
        await gateway.run(reader, writer)  # type: ignore[arg-type]
    finally:
        pump.cancel()


def cmd_serve(args: argparse.Namespace) -> int:
    cfg, policy_path = _resolve_policy_path(args.policy, args.config)
    configure_logging(level=cfg.logging.level, fmt=cfg.logging.format)
    upstream_cmd: list[str] = list(args.upstream_cmd)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        raise ConfigError("missing upstream command; usage: sentinel serve [options] -- <cmd...>")
    asyncio.run(
        _run_stdio_gateway(
            policy_path,
            upstream_cmd,
            server_id=args.server_id,
            max_bytes=args.max_bytes,
            evidence_db=cfg.data_dir / "evidence.db",
        )
    )
    return ExitCode.OK


def _resolve_db(db_arg: Path | None, config_arg: Path | None) -> Path:
    if db_arg is not None:
        return db_arg
    cfg = load_config(config_arg)
    return cfg.data_dir / "evidence.db"


def cmd_trace_list(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args.db, args.config)
    store = EvidenceStore(db_path)
    decision = Decision(args.decision) if args.decision is not None else None
    events = store.list_events(
        limit=args.limit,
        offset=args.offset,
        tool=args.tool,
        decision=decision,
        request_id=args.request_id,
    )
    if args.json:
        _print_json({"events": [e.model_dump(mode="json") for e in events]})
    else:
        for e in events:
            sys.stdout.write(
                f"{e.seq:4d} {e.event_id[:12]} {e.timestamp} "
                f"{e.decision.value:16s} {e.server_id}/{e.tool_name} ({e.execution_status})\n"
            )
    return ExitCode.OK


def cmd_trace_show(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args.db, args.config)
    store = EvidenceStore(db_path)
    event = store.get_event(args.event_id)
    if event is None:
        raise EvidenceError(f"event {args.event_id!r} not found")
    if args.json:
        _print_json(event.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Event: {event.event_id} (seq={event.seq})\n")
        sys.stdout.write(f"Timestamp: {event.timestamp}\n")
        sys.stdout.write(f"Tool: {event.server_id}/{event.tool_name}\n")
        sys.stdout.write(f"Decision: {event.decision.value} ({event.reason_code.value})\n")
        sys.stdout.write(f"Status: {event.execution_status}\n")
        sys.stdout.write(f"Hash: {event.event_hash}\n")
    return ExitCode.OK


def cmd_trace_verify(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args.db, args.config)
    store = EvidenceStore(db_path)
    result = store.verify()
    if args.json:
        _print_json(result.model_dump(mode="json"))
    else:
        status = "VALID" if result.valid else "INVALID"
        sys.stdout.write(f"Chain {status}: checked {result.checked_events} event(s)\n")
        for err in result.errors:
            sys.stdout.write(f"  error: {err}\n")
    return ExitCode.OK if result.valid else ExitCode.EVIDENCE


def cmd_report_export(args: argparse.Namespace) -> int:
    db_path = _resolve_db(args.db, args.config)
    store = EvidenceStore(db_path)
    decision = Decision(args.decision) if args.decision is not None else None
    payload = store.export_json(out_path=args.out, tool=args.tool, decision=decision)
    if args.out is None:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(f"exported {len(payload)} event(s) to {args.out}\n")
    return ExitCode.OK


def _resolve_named_db(db_arg: Path | None, config_arg: Path | None, name: str) -> Path:
    if db_arg is not None:
        return db_arg
    cfg = load_config(config_arg)
    return cfg.data_dir / name


def cmd_identity_list(args: argparse.Namespace) -> int:
    store = IdentityStore(_resolve_named_db(args.db, args.config, "identity.db"))
    records = store.list_identities(server_id=args.server_id)
    if args.json:
        _print_json({"identities": [r.model_dump(mode="json") for r in records]})
    else:
        for r in records:
            trusted = r.trusted_fingerprint[:12] if r.trusted_fingerprint else "untrusted"
            sys.stdout.write(
                f"{r.server_id}/{r.tool_name}: "
                f"obs={r.observed_fingerprint[:12]} trusted={trusted}\n"
            )
    return ExitCode.OK


def cmd_identity_inspect(args: argparse.Namespace) -> int:
    store = IdentityStore(_resolve_named_db(args.db, args.config, "identity.db"))
    rec = store.get_identity(args.server_id, args.tool)
    if rec is None:
        raise SentinelError(f"tool {args.server_id}/{args.tool} not found")
    if args.json:
        _print_json(rec.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Tool: {rec.server_id}/{rec.tool_name}\n")
        sys.stdout.write(f"Observed: {rec.observed_fingerprint}\n")
        sys.stdout.write(f"Trusted: {rec.trusted_fingerprint or 'untrusted'}\n")
    return ExitCode.OK


def cmd_identity_trust(args: argparse.Namespace) -> int:
    store = IdentityStore(_resolve_named_db(args.db, args.config, "identity.db"))
    fp = store.trust(args.server_id, args.tool)
    if args.json:
        _print_json(fp.model_dump(mode="json"))
    else:
        sys.stdout.write(f"trusted: {fp.server_id}/{fp.tool_name} ({fp.fingerprint[:12]})\n")
    return ExitCode.OK


def cmd_identity_verify(args: argparse.Namespace) -> int:
    store = IdentityStore(_resolve_named_db(args.db, args.config, "identity.db"))
    records = store.list_identities()
    drifted = [
        r
        for r in records
        if r.trusted_fingerprint and r.trusted_fingerprint != r.observed_fingerprint
    ]
    untrusted = [r for r in records if not r.trusted_fingerprint]
    ok = not drifted and not untrusted
    if args.json:
        _print_json(
            {
                "valid": ok,
                "total": len(records),
                "drifted": [f"{r.server_id}/{r.tool_name}" for r in drifted],
                "untrusted": [f"{r.server_id}/{r.tool_name}" for r in untrusted],
            }
        )
    else:
        sys.stdout.write(
            f"identities={len(records)} drifted={len(drifted)} untrusted={len(untrusted)}\n"
        )
    return ExitCode.OK if ok else ExitCode.FAILURE


def cmd_approval_list(args: argparse.Namespace) -> int:
    store = ApprovalStore(_resolve_named_db(args.db, args.config, "approvals.db"))
    records = store.list_approvals(status=args.status)
    if args.json:
        _print_json({"approvals": [r.model_dump(mode="json") for r in records]})
    else:
        for r in records:
            sys.stdout.write(
                f"{r.approval_id[:12]} {r.status:9s} "
                f"{r.server_id}/{r.tool_name} exp={r.expires_at}\n"
            )
    return ExitCode.OK


def cmd_approval_inspect(args: argparse.Namespace) -> int:
    store = ApprovalStore(_resolve_named_db(args.db, args.config, "approvals.db"))
    rec = store.get(args.approval_id)
    if rec is None:
        raise ApprovalError(f"approval {args.approval_id!r} not found")
    if args.json:
        _print_json(rec.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Approval: {rec.approval_id}\n")
        sys.stdout.write(f"Status: {rec.status}\n")
        sys.stdout.write(f"Tool: {rec.server_id}/{rec.tool_name}\n")
        sys.stdout.write(f"Args hash: {rec.arguments_hash}\n")
    return ExitCode.OK


def cmd_attack_list(args: argparse.Namespace) -> int:
    scenarios = builtin_scenarios()
    if args.category is not None:
        scenarios = [s for s in scenarios if s.category == args.category]
    if args.json:
        _print_json(
            {
                "scenarios": [
                    {
                        "scenario_id": s.scenario_id,
                        "category": s.category,
                        "severity": s.severity.value,
                        "is_positive": s.is_positive,
                        "threat_description": s.threat_description,
                    }
                    for s in scenarios
                ]
            }
        )
    else:
        for s in scenarios:
            sys.stdout.write(f"{s.scenario_id:8s} {s.category:36s} {s.severity.value}\n")
    return ExitCode.OK


def cmd_attack_inspect(args: argparse.Namespace) -> int:
    by_id = {s.scenario_id: s for s in builtin_scenarios()}
    scenario = by_id.get(args.scenario_id)
    if scenario is None:
        raise SentinelError(f"unknown scenario {args.scenario_id!r}")
    if args.json:
        _print_json(scenario.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Scenario: {scenario.scenario_id} ({scenario.category})\n")
        sys.stdout.write(f"Severity: {scenario.severity.value}\n")
        sys.stdout.write(f"Threat: {scenario.threat_description}\n")
    return ExitCode.OK


def cmd_attack_run(args: argparse.Namespace) -> int:
    report = run_benchmark(category=args.category)
    if args.json:
        _print_json(report.model_dump(mode="json"))
    else:
        sys.stdout.write(
            f"Attack Lab: {report.passed_scenarios}/{report.total_scenarios} passed "
            f"(errors={report.execution_errors})\n"
        )
        for r in report.results:
            status = "PASS" if r.passed else "FAIL"
            sys.stdout.write(f"  [{status}] {r.scenario_id} ({r.category})\n")
    return ExitCode.OK if report.failed_scenarios == 0 else ExitCode.FAILURE


def cmd_attack_benchmark(args: argparse.Namespace) -> int:
    report = run_benchmark()
    if args.out_dir is not None:
        write_reports(report, args.out_dir)
    if args.json:
        _print_json(report.model_dump(mode="json"))
    else:
        cm = report.confusion_matrix
        sys.stdout.write(
            f"Benchmark {report.metadata.run_id}: "
            f"{report.passed_scenarios}/{report.total_scenarios} passed | "
            f"TP={cm.true_positives} TN={cm.true_negatives} "
            f"FP={cm.false_positives} FN={cm.false_negatives}\n"
        )
    return ExitCode.OK


def cmd_attack_mutations(args: argparse.Namespace) -> int:
    report = run_attack_mutations(scenario_id=args.scenario_id)
    if args.json:
        _print_json(report.model_dump(mode="json"))
    else:
        rate = f"{report.kill_rate:.2%}" if report.kill_rate is not None else "N/A"
        sys.stdout.write(f"Mutations: {report.killed}/{report.total_mutants} killed ({rate})\n")
    return ExitCode.OK


def cmd_attack_report(args: argparse.Namespace) -> int:
    report = run_benchmark()
    json_path, md_path = write_reports(report, args.out_dir)
    sys.stdout.write(f"wrote {json_path} and {md_path}\n")
    return ExitCode.OK


def cmd_replay_list(args: argparse.Namespace) -> int:
    store = EvidenceStore(_resolve_named_db(args.db, args.config, "evidence.db"))
    events = store.list_events(limit=args.limit)
    if args.json:
        _print_json({"events": [event_to_replay_input(e).model_dump(mode="json") for e in events]})
    else:
        for e in events:
            sys.stdout.write(
                f"{e.event_id[:12]} {e.decision.value:16s} {e.server_id}/{e.tool_name} "
                f"policy={e.policy_version}\n"
            )
    return ExitCode.OK


def cmd_replay_inspect(args: argparse.Namespace) -> int:
    store = EvidenceStore(_resolve_named_db(args.db, args.config, "evidence.db"))
    event = store.get_event(args.event_id)
    if event is None:
        raise EvidenceError(f"event {args.event_id!r} not found")
    inp = event_to_replay_input(event)
    if args.json:
        _print_json(inp.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Event: {inp.event_id}\n")
        sys.stdout.write(f"Tool: {inp.server_id}/{inp.tool_name}\n")
        sys.stdout.write(
            f"Original: {inp.original_decision.value} ({inp.original_policy_version})\n"
        )
    return ExitCode.OK


def cmd_replay_run(args: argparse.Namespace) -> int:
    db_path = _resolve_named_db(args.db, args.config, "evidence.db")
    store = EvidenceStore(db_path)
    event = store.get_event(args.event_id)
    if event is None:
        raise EvidenceError(f"event {args.event_id!r} not found")
    snap_dir = args.snapshots_dir or db_path.with_name("snapshots")
    snap_store = PolicySnapshotStore(snap_dir)
    policy = load_policy(args.policy) if args.policy is not None else None
    if policy is not None:
        res = replay_event(event, mode="snapshot", policy=policy, snapshot_store=snap_store)
    else:
        res = replay_event(event, mode="historical", snapshot_store=snap_store)
    if args.out_dir is not None:
        write_replay_reports(res, args.out_dir)
    if args.json:
        _print_json(res.model_dump(mode="json"))
    else:
        sys.stdout.write(f"Replay {res.run_id} ({res.mode}): replayable={res.replayable}\n")
        if res.diff is not None:
            sys.stdout.write(f"  diff: {res.diff.change_summary} — {res.diff.explanation}\n")
        elif res.non_replayable_reason:
            sys.stdout.write(f"  reason: {res.non_replayable_reason}\n")
    return ExitCode.OK if res.replayable else ExitCode.FAILURE


def cmd_replay_compare(args: argparse.Namespace) -> int:
    db_path = _resolve_named_db(args.db, args.config, "evidence.db")
    store = EvidenceStore(db_path)
    event = store.get_event(args.event_id)
    if event is None:
        raise EvidenceError(f"event {args.event_id!r} not found")
    policy = load_policy(args.policy)
    res = replay_event(event, mode="current", policy=policy)
    if args.out_dir is not None:
        write_replay_reports(res, args.out_dir)
    if args.json:
        _print_json(res.model_dump(mode="json"))
    else:
        sys.stdout.write(
            f"Compare {res.run_id}: {res.diff.change_summary if res.diff else 'N/A'}\n"
        )
        if res.diff is not None:
            sys.stdout.write(f"  {res.diff.explanation}\n")
    return ExitCode.OK


def cmd_replay_report(args: argparse.Namespace) -> int:
    md_path = args.out_dir / f"{args.run_id}.md"
    if not md_path.exists():
        raise SentinelError(f"replay report {md_path} not found")
    sys.stdout.write(md_path.read_text(encoding="utf-8"))
    return ExitCode.OK


def cmd_api(args: argparse.Namespace) -> int:
    import uvicorn
    from pydantic import ValidationError

    from sentinel.api.app import create_app
    from sentinel.core.config import ApiConfig

    cfg = load_config(args.config)
    host = args.host or cfg.api.host
    port = args.port or cfg.api.port
    try:
        validated = ApiConfig(host=host, port=port, allow_remote=cfg.api.allow_remote)
    except ValidationError as exc:
        raise ConfigError(f"invalid API binding configuration: {exc.errors()[0]['msg']}") from exc

    configure_logging(level=cfg.logging.level, fmt=cfg.logging.format)
    sys.stderr.write(f"MCP Sentinel API listening on http://{validated.host}:{validated.port}\n")
    sys.stderr.write(f"API token stored at: {cfg.data_dir / '.api_token'}\n")
    uvicorn.run(create_app(cfg), host=validated.host, port=validated.port, log_level="warning")
    return ExitCode.OK
