from __future__ import annotations

from sentinel.core.models import Decision
from sentinel.policy.diff import diff_policies
from sentinel.policy.loader import parse_policy
from sentinel.policy.testing import parse_test_suite

OLD_POLICY = """
schema_version: 1
version: "1.0"
default: deny
rules:
  - id: allow-read
    effect: allow
    match:
      server: fs
      tool: read_file
  - id: legacy-rule
    effect: deny
    match:
      server: fs
      tool: delete_file
"""

NEW_POLICY = """
schema_version: 1
version: "1.1"
default: allow
rules:
  - id: allow-read
    effect: require_approval
    match:
      server: fs
      tool: read_file
  - id: deny-exec
    effect: deny
    match:
      server: shell
      tool: "*"
"""


def test_diff_identical_policies_has_no_changes() -> None:
    p1 = parse_policy(OLD_POLICY)
    p2 = parse_policy(OLD_POLICY)
    d = diff_policies(p1, p2)
    assert not d.has_changes
    assert d.added_rules == []
    assert d.removed_rules == []
    assert d.modified_rules == []
    assert d.default_changed is None


def test_diff_detects_rule_and_default_changes_and_decision_diffs() -> None:
    old = parse_policy(OLD_POLICY)
    new = parse_policy(NEW_POLICY)
    suite = parse_test_suite(
        """
cases:
  - name: read file
    call: { server: fs, tool: read_file }
    expect: { decision: allow }
  - name: unknown tool
    call: { server: other, tool: ping }
    expect: { decision: deny }
"""
    )
    d = diff_policies(old, new, suite=suite)
    assert d.has_changes
    assert d.default_changed == (Decision.DENY, Decision.ALLOW)
    assert d.added_rules == ["deny-exec"]
    assert d.removed_rules == ["legacy-rule"]
    assert len(d.modified_rules) == 1
    assert d.modified_rules[0].rule_id == "allow-read"
    assert d.modified_rules[0].old_effect == "allow"
    assert d.modified_rules[0].new_effect == "require_approval"
    assert "effect" in d.modified_rules[0].changed_fields

    assert len(d.decision_diffs) == 2
    by_name = {item.case_name: item for item in d.decision_diffs}
    assert by_name["read file"].old_decision is Decision.ALLOW
    assert by_name["read file"].new_decision is Decision.REQUIRE_APPROVAL
    assert by_name["unknown tool"].old_decision is Decision.DENY
    assert by_name["unknown tool"].new_decision is Decision.ALLOW
