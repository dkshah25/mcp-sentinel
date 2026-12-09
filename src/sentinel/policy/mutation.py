"""Policy mutation testing to measure test-suite strength."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from sentinel.policy.schema import Policy, Rule
from sentinel.policy.testing import PolicyTestSuite, run_policy_tests

MutationKind = Literal["flip_effect", "drop_rule", "widen_glob", "remove_constraint"]


class PolicyMutant(BaseModel):
    """A single mutated policy ready for evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: MutationKind
    rule_id: str
    description: str
    policy: Policy


class MutantResult(BaseModel):
    """Outcome of running the test suite against one mutant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: MutationKind
    rule_id: str
    description: str
    killed: bool


class MutationReport(BaseModel):
    """Summary of mutation testing across all generated mutants."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_mutants: int
    killed: int
    survived: int
    kill_rate: float
    mutants: list[MutantResult]

    @property
    def surviving_mutants(self) -> list[MutantResult]:
        return [m for m in self.mutants if not m.killed]


def _replace_rule(policy: Policy, index: int, new_rule: Rule) -> Policy:
    rules = list(policy.rules)
    rules[index] = new_rule
    return policy.model_copy(update={"rules": rules})


def generate_mutants(policy: Policy) -> list[PolicyMutant]:
    """Generate policy mutants: flip effect, drop rule, widen glob, remove constraint."""
    mutants: list[PolicyMutant] = []

    for idx, rule in enumerate(policy.rules):
        # 1. Flip rule effect
        flipped_effect: Literal["allow", "deny", "require_approval"] = (
            "deny" if rule.effect == "allow" else "allow"
        )
        mutants.append(
            PolicyMutant(
                kind="flip_effect",
                rule_id=rule.id,
                description=f"flip {rule.id!r} effect {rule.effect} -> {flipped_effect}",
                policy=_replace_rule(
                    policy, idx, rule.model_copy(update={"effect": flipped_effect})
                ),
            )
        )

        # 2. Drop rule
        remaining = [r for i, r in enumerate(policy.rules) if i != idx]
        mutants.append(
            PolicyMutant(
                kind="drop_rule",
                rule_id=rule.id,
                description=f"drop rule {rule.id!r}",
                policy=policy.model_copy(update={"rules": remaining}),
            )
        )

        # 3. Widen globs
        if rule.match.server != "*":
            widened_match = rule.match.model_copy(update={"server": "*"})
            mutants.append(
                PolicyMutant(
                    kind="widen_glob",
                    rule_id=rule.id,
                    description=f"widen {rule.id!r} server {rule.match.server!r} -> '*'",
                    policy=_replace_rule(
                        policy, idx, rule.model_copy(update={"match": widened_match})
                    ),
                )
            )
        if rule.match.tool != "*":
            widened_match = rule.match.model_copy(update={"tool": "*"})
            mutants.append(
                PolicyMutant(
                    kind="widen_glob",
                    rule_id=rule.id,
                    description=f"widen {rule.id!r} tool {rule.match.tool!r} -> '*'",
                    policy=_replace_rule(
                        policy, idx, rule.model_copy(update={"match": widened_match})
                    ),
                )
            )

        # 4. Remove argument constraints
        for arg_name in rule.match.arguments:
            reduced_args = {k: v for k, v in rule.match.arguments.items() if k != arg_name}
            reduced_match = rule.match.model_copy(update={"arguments": reduced_args})
            mutants.append(
                PolicyMutant(
                    kind="remove_constraint",
                    rule_id=rule.id,
                    description=f"remove argument constraint {arg_name!r} from {rule.id!r}",
                    policy=_replace_rule(
                        policy, idx, rule.model_copy(update={"match": reduced_match})
                    ),
                )
            )

    return mutants


def run_mutation_tests(policy: Policy, suite: PolicyTestSuite) -> MutationReport:
    """Run ``suite`` against every mutant of ``policy`` and report killed/surviving mutants."""
    mutants = generate_mutants(policy)
    results: list[MutantResult] = []
    killed_count = 0

    for mutant in mutants:
        report = run_policy_tests(mutant.policy, suite)
        killed = not report.all_passed
        if killed:
            killed_count += 1
        results.append(
            MutantResult(
                kind=mutant.kind,
                rule_id=mutant.rule_id,
                description=mutant.description,
                killed=killed,
            )
        )

    total = len(results)
    survived = total - killed_count
    kill_rate = 1.0 if total == 0 else killed_count / total
    return MutationReport(
        total_mutants=total,
        killed=killed_count,
        survived=survived,
        kill_rate=kill_rate,
        mutants=results,
    )
