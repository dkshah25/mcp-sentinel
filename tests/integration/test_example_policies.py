from __future__ import annotations

import json
from pathlib import Path

from sentinel.policy.loader import lint_policy, load_policy
from sentinel.policy.schema import Policy
from sentinel.policy.testing import load_test_suite, run_policy_tests

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = ROOT / "policies" / "examples"
SCHEMA_PATH = ROOT / "policies" / "schemas" / "policy.schema.json"


def test_example_policies_parse_and_pass_suites() -> None:
    policy_files = sorted(
        p for p in EXAMPLES_DIR.glob("*.yaml") if not p.name.endswith(".tests.yaml")
    )
    assert len(policy_files) >= 2

    for policy_path in policy_files:
        policy = load_policy(policy_path)
        assert lint_policy(policy) == []

        suite_path = policy_path.with_name(f"{policy_path.stem}.tests.yaml")
        assert suite_path.exists(), f"missing test suite for {policy_path.name}"
        suite = load_test_suite(suite_path)
        report = run_policy_tests(policy, suite)
        assert report.all_passed, f"{policy_path.name} failed: {report.results}"


def test_exported_json_schema_is_current() -> None:
    assert SCHEMA_PATH.exists()
    exported = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert exported == Policy.model_json_schema()
