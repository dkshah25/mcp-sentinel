from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.errors import PolicyValidationError
from sentinel.core.models import Decision, ReasonCode
from sentinel.policy.loader import parse_policy
from sentinel.policy.testing import load_test_suite, parse_test_suite, run_policy_tests

POLICY_YAML = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match:
      server: fs
      tool: read_file
      arguments:
        path:
          regex: "^/workspace/.*"
  - id: deny-env
    effect: deny
    match:
      server: fs
      tool: "*"
      arguments:
        path:
          regex_search: "\\\\.env$"
  - id: approve-write
    effect: require_approval
    match:
      server: fs
      tool: write_file
"""


def test_parse_and_run_passing_suite() -> None:
    policy = parse_policy(POLICY_YAML)
    suite = parse_test_suite(
        """
cases:
  - name: allow workspace read
    call:
      server: fs
      tool: read_file
      arguments:
        path: /workspace/README.md
    expect:
      decision: allow
      rule: allow-read
      reason: ALLOW_RULE
  - name: deny env file
    call:
      server: fs
      tool: read_file
      arguments:
        path: /workspace/.env
    expect:
      decision: deny
      rule: deny-env
      reason: ARGUMENT_VIOLATION
  - name: approve write
    call:
      server: fs
      tool: write_file
      arguments:
        path: /workspace/out.txt
    expect:
      decision: require_approval
      rule: approve-write
  - name: default deny unknown tool
    call:
      server: other
      tool: delete_all
    expect:
      decision: deny
      reason: DEFAULT_DENY
"""
    )
    report = run_policy_tests(policy, suite)
    assert report.all_passed
    assert report.total == 4
    assert report.passed == 4
    assert report.failed == 0
    assert report.policy_version.startswith("1.0@")


def test_run_detects_decision_rule_and_reason_mismatches() -> None:
    policy = parse_policy(POLICY_YAML)
    suite = parse_test_suite(
        """
cases:
  - name: wrong decision
    call:
      server: fs
      tool: write_file
    expect:
      decision: allow
  - name: wrong rule and reason
    call:
      server: fs
      tool: read_file
      arguments:
        path: /workspace/a.txt
    expect:
      decision: allow
      rule: other-rule
      reason: DEFAULT_ALLOW
"""
    )
    report = run_policy_tests(policy, suite)
    assert not report.all_passed
    assert report.passed == 0
    assert report.failed == 2
    assert report.results[0].actual_decision is Decision.REQUIRE_APPROVAL
    assert any("decision:" in m for m in report.results[0].mismatches)
    assert report.results[1].actual_reason is ReasonCode.ALLOW_RULE
    assert len(report.results[1].mismatches) == 2


def test_parse_test_suite_rejects_duplicate_names_and_empty_cases() -> None:
    with pytest.raises(PolicyValidationError, match="duplicate test case name"):
        parse_test_suite(
            """
cases:
  - name: dup
    call: { server: s, tool: t }
    expect: { decision: deny }
  - name: dup
    call: { server: s, tool: t }
    expect: { decision: deny }
"""
        )

    with pytest.raises(PolicyValidationError):
        parse_test_suite("cases: []")

    with pytest.raises(PolicyValidationError):
        parse_test_suite("not_cases: 1")


def test_load_test_suite_from_disk_and_missing_file(tmp_path: Path) -> None:
    p = tmp_path / "suite.yaml"
    p.write_text(
        """
cases:
  - name: basic
    call: { server: s, tool: t }
    expect: { decision: deny }
""",
        encoding="utf-8",
    )
    suite = load_test_suite(p)
    assert len(suite.cases) == 1

    with pytest.raises(PolicyValidationError, match="cannot read test suite"):
        load_test_suite(tmp_path / "missing.yaml")
