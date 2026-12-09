from __future__ import annotations

from sentinel.policy.loader import parse_policy
from sentinel.policy.mutation import generate_mutants, run_mutation_tests
from sentinel.policy.testing import parse_test_suite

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
"""


def test_generate_mutants_covers_all_four_kinds() -> None:
    policy = parse_policy(POLICY_YAML)
    mutants = generate_mutants(policy)
    kinds = {m.kind for m in mutants}
    assert kinds == {"flip_effect", "drop_rule", "widen_glob", "remove_constraint"}


def test_strong_suite_kills_all_mutants() -> None:
    policy = parse_policy(POLICY_YAML)
    suite = parse_test_suite(
        """
cases:
  - name: allow valid read
    call:
      server: fs
      tool: read_file
      arguments: { path: /workspace/a.txt }
    expect: { decision: allow }
  - name: deny other server
    call:
      server: other
      tool: read_file
      arguments: { path: /workspace/a.txt }
    expect: { decision: deny }
  - name: deny other tool
    call:
      server: fs
      tool: write_file
      arguments: { path: /workspace/a.txt }
    expect: { decision: deny }
  - name: deny outside path
    call:
      server: fs
      tool: read_file
      arguments: { path: /etc/passwd }
    expect: { decision: deny }
"""
    )
    report = run_mutation_tests(policy, suite)
    assert report.total_mutants == 5
    assert report.killed == 5
    assert report.survived == 0
    assert report.kill_rate == 1.0
    assert report.surviving_mutants == []


def test_weak_suite_leaves_surviving_mutants() -> None:
    policy = parse_policy(POLICY_YAML)
    weak_suite = parse_test_suite(
        """
cases:
  - name: only happy path
    call:
      server: fs
      tool: read_file
      arguments: { path: /workspace/a.txt }
    expect: { decision: allow }
"""
    )
    report = run_mutation_tests(policy, weak_suite)
    assert report.killed == 2  # flip_effect and drop_rule
    assert report.survived == 3  # widen_glob (server, tool) and remove_constraint
    assert len(report.surviving_mutants) == 3
