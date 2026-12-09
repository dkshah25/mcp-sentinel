"""Deterministic policy evaluation.

Precedence (order-independent): any matching ``deny`` > any matching ``require_approval`` >
any matching ``allow`` > policy default. Any internal error yields DENY/EVALUATION_ERROR
(fail-closed). Restrictive rules (deny, require_approval) match if ANY interpretation of an
argument satisfies a path constraint; permissive rules (allow) require ALL interpretations to.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import Any

from sentinel.core.canonical import canonical_json
from sentinel.core.errors import PolicyEvaluationError
from sentinel.core.models import Decision, PolicyDecision, ReasonCode, ToolCall
from sentinel.core.redaction import redact_text
from sentinel.policy.loader import policy_version_string
from sentinel.policy.paths import interpret_path, is_within, resolve_root
from sentinel.policy.schema import ArgConstraint, Policy, Rule

MAX_EVAL_STRING = 4096


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _strict_equal(a: Any, b: Any) -> bool:
    return type(a) is type(b) and bool(a == b)


def _globs(spec: str | list[str], value: str) -> bool:
    patterns = [spec] if isinstance(spec, str) else spec
    return any(fnmatchcase(value, p) for p in patterns)


class PolicyEngine:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.version = policy_version_string(policy)

    # -- public ---------------------------------------------------------------------------
    def evaluate(self, call: ToolCall) -> PolicyDecision:
        """Evaluate a call. Never raises: failures become DENY / EVALUATION_ERROR."""
        try:
            return self._evaluate(call)
        except Exception as exc:  # fail closed on ANY error
            text, _ = redact_text(f"{type(exc).__name__}: {exc}")
            return PolicyDecision(
                decision=Decision.DENY,
                reason_code=ReasonCode.EVALUATION_ERROR,
                matched_rule=None,
                policy_version=self.version,
                tool=call.tool,
                explanation=f"Policy evaluation failed; denying (fail-closed). {text}",
            )

    # -- internals ------------------------------------------------------------------------
    def _evaluate(self, call: ToolCall) -> PolicyDecision:
        matched: list[tuple[Rule, list[str]]] = []
        for rule in self.policy.rules:
            kinds = self._match(rule, call)
            if kinds is not None:
                matched.append((rule, kinds))
        log = any(rule.log for rule, _ in matched)

        for effect in ("deny", "require_approval", "allow"):
            for rule, kinds in matched:
                if rule.effect == effect:
                    return self._decision(rule, kinds, call, log)

        default = self.policy.default
        code = {
            Decision.ALLOW: ReasonCode.DEFAULT_ALLOW,
            Decision.DENY: ReasonCode.DEFAULT_DENY,
            Decision.REQUIRE_APPROVAL: ReasonCode.DEFAULT_APPROVAL,
        }[default]
        return PolicyDecision(
            decision=default,
            reason_code=code,
            matched_rule=None,
            policy_version=self.version,
            tool=call.tool,
            explanation=f"No rule matched {call.tool.server_id}/{call.tool.tool_name}; "
            f"policy default is {default.value}.",
            log=log,
        )

    def _decision(self, rule: Rule, kinds: list[str], call: ToolCall, log: bool) -> PolicyDecision:
        decision = rule.decision
        if decision is Decision.DENY:
            if any(k.endswith(("path_within", "path_not_within")) for k in kinds):
                code = ReasonCode.PATH_VIOLATION
            elif kinds:
                code = ReasonCode.ARGUMENT_VIOLATION
            else:
                code = ReasonCode.DENY_RULE
        elif decision is Decision.REQUIRE_APPROVAL:
            code = ReasonCode.APPROVAL_RULE
        else:
            code = ReasonCode.ALLOW_RULE
        detail = f" Matched conditions: {', '.join(kinds)}." if kinds else ""
        why = f" {rule.description}" if rule.description else ""
        return PolicyDecision(
            decision=decision,
            reason_code=code,
            matched_rule=rule.id,
            policy_version=self.version,
            tool=call.tool,
            explanation=(
                f"Rule {rule.id!r} ({rule.effect}) matched "
                f"{call.tool.server_id}/{call.tool.tool_name}.{detail}{why}"
            ),
            log=log,
        )

    def _match(self, rule: Rule, call: ToolCall) -> list[str] | None:
        """Return matched constraint labels (possibly empty) or None if the rule doesn't match."""
        m = rule.match
        if not _globs(m.server, call.tool.server_id) or not _globs(m.tool, call.tool.tool_name):
            return None
        if m.exact_arguments and set(call.arguments) - set(m.arguments):
            return None
        permissive = rule.effect == "allow"
        kinds: list[str] = []
        for name, constraint in m.arguments.items():
            satisfied = self._constraint(constraint, name, call.arguments, permissive)
            if satisfied is None:
                return None
            kinds.extend(f"{name}.{k}" for k in satisfied)
        return kinds

    def _constraint(
        self, c: ArgConstraint, name: str, args: dict[str, Any], permissive: bool
    ) -> list[str] | None:
        present = name in args
        if c.present is not None and c.present != present:
            return None
        if not present:
            return ["present"] if c.present is False else None
        value = args[name]
        used = sorted(c.model_fields_set)
        checks: dict[str, Callable[[], bool]] = {
            "present": lambda: True,
            "equals": lambda: _strict_equal(value, c.equals),
            "one_of": lambda: any(_strict_equal(value, o) for o in (c.one_of or [])),
            "regex": lambda: bool(_compiled(c.regex or "").fullmatch(self._text(value))),
            "regex_search": lambda: bool(_compiled(c.regex_search or "").search(self._text(value))),
            "min_length": lambda: self._length(value) >= (c.min_length or 0),
            "max_length": lambda: self._length(value) <= (c.max_length or 0),
            "path_within": lambda: self._paths(value, c.path_within or [], True, permissive),
            "path_not_within": lambda: self._paths(value, c.path_not_within or [], False, False),
        }
        for kind in used:
            if not checks[kind]():
                return None
        return used

    @staticmethod
    def _text(value: Any) -> str:
        text = value if isinstance(value, str) else canonical_json(value)
        if len(text) > MAX_EVAL_STRING:
            raise PolicyEvaluationError(f"argument exceeds {MAX_EVAL_STRING} characters")
        return text

    @staticmethod
    def _length(value: Any) -> int:
        if isinstance(value, str | list):
            return len(value)
        raise PolicyEvaluationError("length constraint applied to a non-string/list argument")

    def _paths(self, value: Any, roots: list[str], within: bool, permissive: bool) -> bool:
        """Evaluate path_within (within=True) / path_not_within (within=False) for str or list."""
        pol = self.policy
        resolved_roots = [resolve_root(r, resolve_symlinks=pol.resolve_symlinks) for r in roots]
        items = value if isinstance(value, list) else [value]
        if not items:
            return False

        def satisfied(item: Any) -> bool:
            if not isinstance(item, str):
                return not within  # unprovable: not within
            interp = interpret_path(
                item,
                base=pol.path_base,
                home=pol.path_home,
                resolve_symlinks=pol.resolve_symlinks,
            )
            flags = [
                any(is_within(v, r, case_sensitive=pol.path_case_sensitive) for r in resolved_roots)
                for v in interp.resolved
            ]
            if within:  # path_within: permissive needs ALL, restrictive ANY
                if not flags:
                    return False
                return all(flags) if permissive else any(flags)
            return not flags or not all(flags)  # path_not_within (restrictive only)

        results = [satisfied(i) for i in items]
        return all(results) if permissive else any(results)
