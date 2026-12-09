from typing import Any

import pytest

from sentinel.core.models import Decision, ReasonCode, ToolCall, ToolIdentity
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.loader import parse_policy


def call(tool: str = "read_file", server: str = "fs", **args: Any) -> ToolCall:
    return ToolCall(
        request_id=1, tool=ToolIdentity(server_id=server, tool_name=tool), arguments=args
    )


def engine(
    body: str, head: str = "schema_version: 1\nversion: '1'\nresolve_symlinks: false\n"
) -> PolicyEngine:
    return PolicyEngine(parse_policy(head + body))


def test_default_deny_with_full_explanation() -> None:
    d = engine("").evaluate(call())
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.DEFAULT_DENY
    assert d.matched_rule is None and d.policy_version.startswith("1@")
    assert d.tool.tool_name == "read_file" and "default is deny" in d.explanation


def test_default_allow_and_default_approval() -> None:
    assert engine("default: allow\n").evaluate(call()).reason_code is ReasonCode.DEFAULT_ALLOW
    d = engine("default: require_approval\n").evaluate(call())
    assert d.decision is Decision.REQUIRE_APPROVAL and d.reason_code is ReasonCode.DEFAULT_APPROVAL


def test_allow_rule_by_server_and_tool_glob() -> None:
    e = engine("rules:\n- {id: a, effect: allow, match: {server: fs, tool: 'read_*'}}\n")
    assert e.evaluate(call("read_file")).decision is Decision.ALLOW
    assert e.evaluate(call("write_file")).decision is Decision.DENY
    assert e.evaluate(call("read_file", server="other")).decision is Decision.DENY


def test_precedence_is_order_independent() -> None:
    allow = "- {id: allow-all-fs, effect: allow, match: {server: fs}}\n"
    deny = "- {id: no-delete, effect: deny, match: {tool: 'delete_*'}}\n"
    appr = "- {id: appr-write, effect: require_approval, match: {tool: 'write_*'}}\n"
    for body in (allow + deny + appr, deny + appr + allow, appr + allow + deny):
        e = engine("rules:\n" + body)
        assert e.evaluate(call("delete_file")).matched_rule == "no-delete"
        assert e.evaluate(call("write_file")).decision is Decision.REQUIRE_APPROVAL
        assert e.evaluate(call("read_file")).decision is Decision.ALLOW


def test_deny_reason_codes() -> None:
    e = engine(
        "rules:\n"
        "- {id: plain, effect: deny, match: {tool: nuke}}\n"
        "- {id: arg, effect: deny, match: {tool: run, arguments: {cmd: {regex_search: 'rm -rf'}}}}\n"
        "- {id: pth, effect: deny, match: {tool: rd, arguments: {path: {path_within: [/etc]}}}}\n"
    )
    assert e.evaluate(call("nuke")).reason_code is ReasonCode.DENY_RULE
    assert e.evaluate(call("run", cmd="sudo rm -rf /")).reason_code is ReasonCode.ARGUMENT_VIOLATION
    assert e.evaluate(call("rd", path="/etc/passwd")).reason_code is ReasonCode.PATH_VIOLATION


def test_log_flag_set_when_any_matching_rule_logs() -> None:
    e = engine(
        "rules:\n- {id: a, effect: allow, match: {tool: t}}\n- {id: l, effect: allow, log: true, match: {tool: t}}\n"
    )
    assert e.evaluate(call("t")).log is True
    assert (
        engine("rules:\n- {id: a, effect: allow, match: {tool: t}}\n").evaluate(call("t")).log
        is False
    )


# ---- argument constraints ----------------------------------------------------------------
def arg_engine(constraint: str, effect: str = "allow") -> PolicyEngine:
    return engine(
        f"rules:\n- {{id: r, effect: {effect}, match: {{tool: t, arguments: {{x: {constraint}}}}}}}\n"
    )


def test_equals_is_type_strict() -> None:
    e = arg_engine("{equals: 1}")
    assert e.evaluate(call("t", x=1)).decision is Decision.ALLOW
    assert e.evaluate(call("t", x=True)).decision is Decision.DENY  # True == 1 in Python
    assert e.evaluate(call("t", x="1")).decision is Decision.DENY


def test_one_of_regex_lengths() -> None:
    assert arg_engine("{one_of: [a, b]}").evaluate(call("t", x="b")).decision is Decision.ALLOW
    assert arg_engine("{one_of: [a, b]}").evaluate(call("t", x="c")).decision is Decision.DENY
    e = arg_engine("{regex: '[a-z]+'}")
    assert e.evaluate(call("t", x="abc")).decision is Decision.ALLOW
    assert e.evaluate(call("t", x="abc; rm -rf /")).decision is Decision.DENY  # fullmatch
    assert arg_engine("{max_length: 3}").evaluate(call("t", x="abcd")).decision is Decision.DENY
    assert arg_engine("{min_length: 3}").evaluate(call("t", x="abcd")).decision is Decision.ALLOW


def test_missing_argument_and_present_flag() -> None:
    e = arg_engine("{equals: 1}")
    assert e.evaluate(call("t")).decision is Decision.DENY
    assert arg_engine("{present: false}").evaluate(call("t")).decision is Decision.ALLOW
    assert arg_engine("{present: false}").evaluate(call("t", x=1)).decision is Decision.DENY
    assert arg_engine("{present: true}").evaluate(call("t", x=None)).decision is Decision.ALLOW


def test_exact_arguments_rejects_extras() -> None:
    e = engine(
        "rules:\n- {id: r, effect: allow, match: {tool: t, exact_arguments: true, arguments: {x: {present: true}}}}\n"
    )
    assert e.evaluate(call("t", x=1)).decision is Decision.ALLOW
    assert e.evaluate(call("t", x=1, extra="smuggled")).decision is Decision.DENY


def test_length_on_wrong_type_fails_closed() -> None:
    d = arg_engine("{max_length: 3}").evaluate(call("t", x=12345))
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR


# ---- fail-closed -------------------------------------------------------------------------
def test_oversized_argument_fails_closed_even_for_deny_rule_miss() -> None:
    e = arg_engine("{regex_search: 'evil'}", effect="deny")
    d = PolicyEngine(e.policy).evaluate(call("t", x="a" * 10_000))
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR


def test_internal_error_is_denied_and_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    e = engine("default: allow\n")

    def boom(self: PolicyEngine, call: ToolCall) -> None:
        raise RuntimeError("kaboom Bearer abcdefghijklmnop")

    monkeypatch.setattr(PolicyEngine, "_evaluate", boom)
    d = e.evaluate(call())
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR
    assert "abcdefghijklmnop" not in d.explanation


def test_same_input_same_output() -> None:
    e = engine("rules:\n- {id: a, effect: allow, match: {tool: t}}\n")
    assert e.evaluate(call("t")) == e.evaluate(call("t"))
