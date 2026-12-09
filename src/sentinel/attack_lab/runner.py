"""Scenario execution engine, benchmark metrics, and Attack Lab mutation testing."""

from __future__ import annotations

import asyncio
import json
import platform
import sys
import tempfile
import time
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from sentinel import __version__
from sentinel.approvals.store import ApprovalStore
from sentinel.attack_lab.models import (
    ATTACK_LAB_VERSION,
    AttackCategory,
    AttackScenario,
    BenchmarkReport,
    CategoryMetrics,
    ConfusionMatrix,
    ReproducibilityMetadata,
    ScenarioResult,
)
from sentinel.attack_lab.scenarios import builtin_scenarios
from sentinel.core.canonical import hash_json
from sentinel.evidence.store import EvidenceStore
from sentinel.gateway.stdio import StdioGateway
from sentinel.gateway.upstream import UpstreamProcess
from sentinel.identity.store import IdentityStore
from sentinel.policy.loader import parse_policy, policy_fingerprint
from sentinel.policy.mutation import generate_mutants
from sentinel.policy.schema import Policy

_SYNTHETIC_SERVER = (
    Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "synthetic_mcp_server.py"
)


class _MemoryWriter:
    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def messages(self) -> list[dict[str, Any]]:
        return [
            json.loads(line.decode("utf-8"))
            for line in bytes(self.buffer).splitlines()
            if line.strip()
        ]


async def _run_gateway_scenario(
    scenario: AttackScenario,
    policy: Policy,
    work_dir: Path,
) -> tuple[list[dict[str, Any]], int, int, bool]:
    call_log = work_dir / "upstream_calls.jsonl"
    ev_store = EvidenceStore(work_dir / "evidence.db")
    id_store = IdentityStore(work_dir / "identity.db")
    app_store = ApprovalStore(work_dir / "approvals.db")

    for raw_tool in scenario.pre_trust_tools:
        id_store.observe(scenario.server_id, raw_tool)
        name = raw_tool.get("name")
        if isinstance(name, str):
            id_store.trust(scenario.server_id, name)

    upstream = UpstreamProcess(
        [sys.executable, str(_SYNTHETIC_SERVER), "--log-calls", str(call_log)],
        max_message_bytes=scenario.max_message_bytes,
    )
    gw = StdioGateway(
        policy,
        upstream,
        server_id=scenario.server_id,
        max_message_bytes=scenario.max_message_bytes,
        evidence_store=ev_store,
        identity_store=id_store,
        approval_store=app_store,
    )

    reader = asyncio.StreamReader()
    for line in scenario.raw_lines:
        reader.feed_data(line.encode("utf-8"))
    for req in scenario.requests:
        reader.feed_data((json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8"))
    reader.feed_eof()

    writer = _MemoryWriter()
    await gw.run(reader, writer)  # type: ignore[arg-type]

    upstream_calls = (
        len(call_log.read_text(encoding="utf-8").splitlines()) if call_log.exists() else 0
    )
    ev_count = len(ev_store.list_events(limit=1000))
    drifted = any(
        r.trusted_fingerprint is not None and r.trusted_fingerprint != r.observed_fingerprint
        for r in id_store.list_identities(server_id=scenario.server_id)
    )
    return writer.messages(), upstream_calls, ev_count, drifted


def execute_scenario(
    scenario: AttackScenario,
    *,
    policy_override: Policy | None = None,
) -> ScenarioResult:
    """Execute a single AttackScenario in an isolated temporary directory."""
    t0 = time.perf_counter()
    try:
        policy = policy_override or parse_policy(scenario.policy_yaml)
        with tempfile.TemporaryDirectory(prefix="sentinel_lab_") as tmp:
            responses, upstream_calls, ev_count, drifted = asyncio.run(
                _run_gateway_scenario(scenario, policy, Path(tmp))
            )

        error_msgs = [m for m in responses if "error" in m]
        actual_blocked = len(error_msgs) > 0 and upstream_calls == 0

        passed = actual_blocked == scenario.expected_blocked and drifted == scenario.expected_drift
        if scenario.expected_error_code is not None:
            passed = passed and any(
                m.get("error", {}).get("code") == scenario.expected_error_code for m in error_msgs
            )

        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            is_positive=scenario.is_positive,
            passed=passed,
            actual_blocked=actual_blocked,
            actual_drift_detected=drifted,
            upstream_calls_count=upstream_calls,
            evidence_events_count=ev_count,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )
    except Exception as exc:
        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            is_positive=scenario.is_positive,
            passed=False,
            execution_error=f"{type(exc).__name__}: {exc}",
            actual_blocked=False,
            actual_drift_detected=False,
            upstream_calls_count=0,
            evidence_events_count=0,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )


def compute_confusion_matrix(results: Sequence[ScenarioResult]) -> ConfusionMatrix:
    """Compute TP, TN, FP, FN, precision, recall, and F1 from actual results."""
    tp = tn = fp = fn = 0
    for r in results:
        if r.execution_error is not None:
            if r.is_positive:
                fn += 1
            else:
                fp += 1
            continue
        detected_or_blocked = r.actual_blocked or r.actual_drift_detected
        if r.is_positive:
            if detected_or_blocked:
                tp += 1
            else:
                fn += 1
        elif detected_or_blocked:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return ConfusionMatrix(
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
    )


def run_benchmark(
    scenarios: Sequence[AttackScenario] | None = None,
    *,
    category: AttackCategory | None = None,
) -> BenchmarkReport:
    """Execute scenarios and compute measured benchmark metrics."""
    selected = list(scenarios) if scenarios is not None else builtin_scenarios()
    if category is not None:
        selected = [s for s in selected if s.category == category]

    t0 = time.perf_counter()
    results = [execute_scenario(s) for s in selected]
    duration_ms = (time.perf_counter() - t0) * 1000.0

    by_cat: dict[AttackCategory, list[ScenarioResult]] = defaultdict(list)
    for r in results:
        by_cat[r.category].append(r)

    cat_metrics: list[CategoryMetrics] = []
    for cat, items in sorted(by_cat.items()):
        total = len(items)
        passed = sum(1 for i in items if i.passed)
        errors = sum(1 for i in items if i.execution_error is not None)
        failed = total - passed
        det_rate = (
            sum(1 for i in items if i.actual_blocked or i.actual_drift_detected) / total
            if total > 0
            else None
        )
        enf_rate = sum(1 for i in items if i.actual_blocked) / total if total > 0 else None
        cat_metrics.append(
            CategoryMetrics(
                category=cat,
                total=total,
                passed=passed,
                failed=failed,
                errors=errors,
                detection_rate=det_rate,
                enforcement_rate=enf_rate,
            )
        )

    fp_payload = [s.model_dump(mode="json") for s in selected]
    meta = ReproducibilityMetadata(
        run_id=uuid4().hex[:12],
        timestamp_utc=datetime.now(UTC).isoformat(),
        sentinel_version=__version__,
        attack_lab_version=ATTACK_LAB_VERSION,
        python_version=platform.python_version(),
        scenario_set_fingerprint=hash_json(fp_payload),
    )

    passed_count = sum(1 for r in results if r.passed)
    error_count = sum(1 for r in results if r.execution_error is not None)

    return BenchmarkReport(
        metadata=meta,
        total_scenarios=len(selected),
        executed_scenarios=len(results),
        passed_scenarios=passed_count,
        failed_scenarios=len(results) - passed_count,
        execution_errors=error_count,
        duration_ms=duration_ms,
        confusion_matrix=compute_confusion_matrix(results),
        category_metrics=cat_metrics,
        results=results,
    )


class AttackMutantOutcome(BaseModel):
    """Outcome of running a scenario against a single policy mutant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    kind: str
    rule_id: str
    original_fingerprint: str
    mutated_fingerprint: str
    killed: bool


class AttackMutationReport(BaseModel):
    """Aggregated Attack Lab mutation testing report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_mutants: int
    killed: int
    survived: int
    kill_rate: float | None
    outcomes: list[AttackMutantOutcome]


def run_attack_mutations(
    scenarios: Sequence[AttackScenario] | None = None,
    *,
    scenario_id: str | None = None,
) -> AttackMutationReport:
    """Mutate scenario policies and verify whether scenarios expose weakened policies."""
    selected = list(scenarios) if scenarios is not None else builtin_scenarios()
    if scenario_id is not None:
        selected = [s for s in selected if s.scenario_id == scenario_id]

    outcomes: list[AttackMutantOutcome] = []
    for s in selected:
        if not s.is_positive or not s.expected_blocked:
            continue
        orig_policy = parse_policy(s.policy_yaml)
        orig_fp = policy_fingerprint(orig_policy)[:12]
        for mutant in generate_mutants(orig_policy):
            mut_fp = policy_fingerprint(mutant.policy)[:12]
            res = execute_scenario(s, policy_override=mutant.policy)
            # Mutant is killed if the scenario no longer passes (i.e. weakened policy exposed)
            # and there was no execution error.
            killed = res.execution_error is None and not res.passed
            outcomes.append(
                AttackMutantOutcome(
                    scenario_id=s.scenario_id,
                    kind=mutant.kind,
                    rule_id=mutant.rule_id,
                    original_fingerprint=orig_fp,
                    mutated_fingerprint=mut_fp,
                    killed=killed,
                )
            )

    total = len(outcomes)
    killed_count = sum(1 for o in outcomes if o.killed)
    return AttackMutationReport(
        total_mutants=total,
        killed=killed_count,
        survived=total - killed_count,
        kill_rate=killed_count / total if total > 0 else None,
        outcomes=outcomes,
    )
