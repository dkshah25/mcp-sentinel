"""Rule-level and decision-level diffing between two policies."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.models import Decision, ReasonCode
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.loader import policy_version_string
from sentinel.policy.schema import Policy, Rule
from sentinel.policy.testing import PolicyTestSuite


class RuleChange(BaseModel):
    """Difference in a rule present in both policies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    old_effect: str
    new_effect: str
    changed_fields: list[str]


class DecisionDiff(BaseModel):
    """Difference in evaluation outcome for a single test case."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    case_name: str
    old_decision: Decision
    new_decision: Decision
    old_rule: str | None
    new_rule: str | None
    old_reason: ReasonCode
    new_reason: ReasonCode


class PolicyDiff(BaseModel):
    """Structured diff between two policies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    old_version: str
    new_version: str
    default_changed: tuple[Decision, Decision] | None = None
    added_rules: list[str] = Field(default_factory=list)
    removed_rules: list[str] = Field(default_factory=list)
    modified_rules: list[RuleChange] = Field(default_factory=list)
    decision_diffs: list[DecisionDiff] = Field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(
            self.default_changed is not None
            or self.added_rules
            or self.removed_rules
            or self.modified_rules
            or self.decision_diffs
        )


def _rule_dump(rule: Rule) -> dict[str, object]:
    return rule.model_dump(mode="json")


def diff_policies(
    old: Policy,
    new: Policy,
    suite: PolicyTestSuite | None = None,
) -> PolicyDiff:
    """Compute rule-level differences and optional decision differences across ``suite``."""
    old_by_id = {r.id: r for r in old.rules}
    new_by_id = {r.id: r for r in new.rules}

    added = [rid for rid in new_by_id if rid not in old_by_id]
    removed = [rid for rid in old_by_id if rid not in new_by_id]

    modified: list[RuleChange] = []
    for rid, old_rule in old_by_id.items():
        if rid not in new_by_id:
            continue
        new_rule = new_by_id[rid]
        old_data = _rule_dump(old_rule)
        new_data = _rule_dump(new_rule)
        if old_data != new_data:
            changed = sorted(
                k for k in set(old_data) | set(new_data) if old_data.get(k) != new_data.get(k)
            )
            modified.append(
                RuleChange(
                    rule_id=rid,
                    old_effect=old_rule.effect,
                    new_effect=new_rule.effect,
                    changed_fields=changed,
                )
            )

    decision_diffs: list[DecisionDiff] = []
    if suite is not None:
        old_engine = PolicyEngine(old)
        new_engine = PolicyEngine(new)
        for case in suite.cases:
            call = case.call.to_tool_call(request_id=case.name)
            old_dec = old_engine.evaluate(call)
            new_dec = new_engine.evaluate(call)
            if (
                old_dec.decision != new_dec.decision
                or old_dec.matched_rule != new_dec.matched_rule
                or old_dec.reason_code != new_dec.reason_code
            ):
                decision_diffs.append(
                    DecisionDiff(
                        case_name=case.name,
                        old_decision=old_dec.decision,
                        new_decision=new_dec.decision,
                        old_rule=old_dec.matched_rule,
                        new_rule=new_dec.matched_rule,
                        old_reason=old_dec.reason_code,
                        new_reason=new_dec.reason_code,
                    )
                )

    default_changed = (old.default, new.default) if old.default != new.default else None

    return PolicyDiff(
        old_version=policy_version_string(old),
        new_version=policy_version_string(new),
        default_changed=default_changed,
        added_rules=added,
        removed_rules=removed,
        modified_rules=modified,
        decision_diffs=decision_diffs,
    )
