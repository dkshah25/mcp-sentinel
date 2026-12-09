"""YAML policy test-case loading, validation, and execution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sentinel.core.errors import PolicyValidationError
from sentinel.core.models import Decision, ReasonCode, ToolCall, ToolIdentity
from sentinel.core.yamlio import load_yaml_mapping
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.schema import Policy


class TestCallSpec(BaseModel):
    """Tool call specification inside a policy test case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server: str = Field(default="default", min_length=1)
    tool: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)

    def to_tool_call(self, request_id: str = "test") -> ToolCall:
        return ToolCall(
            request_id=request_id,
            tool=ToolIdentity(
                server_id=self.server,
                tool_name=self.tool,
            ),
            arguments=self.arguments,
        )


class TestExpectation(BaseModel):
    """Expected policy decision for a test case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: Decision
    rule: str | None = None
    reason: ReasonCode | None = None


class PolicyTestCase(BaseModel):
    """A single named policy test case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(..., min_length=1)
    call: TestCallSpec
    expect: TestExpectation


class PolicyTestSuite(BaseModel):
    """Collection of policy test cases loaded from YAML."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cases: list[PolicyTestCase] = Field(..., min_length=1)

    @field_validator("cases")
    @classmethod
    def _unique_names(cls, cases: list[PolicyTestCase]) -> list[PolicyTestCase]:
        seen: set[str] = set()
        for case in cases:
            if case.name in seen:
                raise ValueError(f"duplicate test case name {case.name!r}")
            seen.add(case.name)
        return cases


class CaseResult(BaseModel):
    """Outcome of running a single policy test case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    passed: bool
    expected_decision: Decision
    actual_decision: Decision
    expected_rule: str | None = None
    actual_rule: str | None = None
    expected_reason: ReasonCode | None = None
    actual_reason: ReasonCode
    explanation: str
    mismatches: list[str] = Field(default_factory=list)


class PolicyTestReport(BaseModel):
    """Aggregated results of running a PolicyTestSuite against a Policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str
    total: int
    passed: int
    failed: int
    results: list[CaseResult]

    @property
    def all_passed(self) -> bool:
        return self.failed == 0


def parse_test_suite(text: str, *, source: str = "<string>") -> PolicyTestSuite:
    """Parse and validate a YAML policy test suite."""
    try:
        data = load_yaml_mapping(text, source=source)
    except ValueError as exc:
        raise PolicyValidationError(str(exc)) from exc
    try:
        return PolicyTestSuite.model_validate(data)
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        ]
        raise PolicyValidationError(
            f"{source}: invalid test suite: " + "; ".join(problems),
            details={"problems": problems},
        ) from exc


def load_test_suite(path: Path) -> PolicyTestSuite:
    """Load and validate a YAML policy test suite from disk."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError(f"cannot read test suite {path}: {exc}") from exc
    return parse_test_suite(text, source=str(path))


def run_policy_tests(policy: Policy, suite: PolicyTestSuite) -> PolicyTestReport:
    """Evaluate every case in ``suite`` against ``policy`` and compare expectations."""
    engine = PolicyEngine(policy)
    results: list[CaseResult] = []
    passed_count = 0

    for case in suite.cases:
        actual = engine.evaluate(case.call.to_tool_call(request_id=case.name))
        mismatches: list[str] = []
        if actual.decision != case.expect.decision:
            mismatches.append(
                f"decision: expected {case.expect.decision.value}, got {actual.decision.value}"
            )
        if case.expect.rule is not None and actual.matched_rule != case.expect.rule:
            mismatches.append(f"rule: expected {case.expect.rule!r}, got {actual.matched_rule!r}")
        if case.expect.reason is not None and actual.reason_code != case.expect.reason:
            mismatches.append(
                f"reason: expected {case.expect.reason.value}, got {actual.reason_code.value}"
            )

        passed = not mismatches
        if passed:
            passed_count += 1

        results.append(
            CaseResult(
                name=case.name,
                passed=passed,
                expected_decision=case.expect.decision,
                actual_decision=actual.decision,
                expected_rule=case.expect.rule,
                actual_rule=actual.matched_rule,
                expected_reason=case.expect.reason,
                actual_reason=actual.reason_code,
                explanation=actual.explanation,
                mismatches=mismatches,
            )
        )

    total = len(results)
    return PolicyTestReport(
        policy_version=engine.version,
        total=total,
        passed=passed_count,
        failed=total - passed_count,
        results=results,
    )
