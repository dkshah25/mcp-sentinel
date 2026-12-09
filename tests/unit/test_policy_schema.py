import pytest

from sentinel.core.errors import PolicyValidationError
from sentinel.core.models import Decision
from sentinel.policy.loader import (
    lint_policy,
    parse_policy,
    policy_fingerprint,
    policy_version_string,
)

BASE = "schema_version: 1\nversion: '1.0.0'\n"


def test_minimal_policy_defaults_to_deny() -> None:
    p = parse_policy(BASE)
    assert p.default is Decision.DENY and p.rules == []


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ("version: '1'\n", "schema_version"),
        (BASE + "bogus: 1\n", "bogus"),
        (BASE + "default: maybe\n", "default"),
        (BASE + "rules:\n- {id: a, effect: nuke}\n", "effect"),
        (BASE + "rules:\n- {id: 'bad id!', effect: allow}\n", "rule id"),
        (BASE + "rules:\n- {id: a, effect: allow}\n- {id: a, effect: deny}\n", "duplicate rule id"),
        (BASE + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {}}}}\n", "at least one"),
        (
            BASE + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {regex: '('}}}}\n",
            "regex",
        ),
        (
            BASE
            + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {path_within: [rel]}}}}\n",
            "absolute",
        ),
        (
            BASE + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {path_within: [/]}}}}\n",
            "'/'",
        ),
        (
            BASE
            + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {path_within: [/a/../b]}}}}\n",
            "'..'",
        ),
        (
            BASE
            + "rules:\n- {id: a, effect: deny, match: {arguments: {p: {present: false, equals: 1}}}}\n",
            "present: false",
        ),
        (
            BASE
            + "rules:\n- {id: a, effect: allow, match: {arguments: {p: {path_not_within: [/x]}}}}\n",
            "not allowed in allow",
        ),
        (BASE + "path_base: relative\n", "absolute"),
        ("a: 1\na: 2\n", "duplicate"),
        ("- 1\n", "mapping"),
    ],
)
def test_invalid_policies_rejected(text: str, needle: str) -> None:
    with pytest.raises(PolicyValidationError, match=needle):
        parse_policy(text)


def test_fingerprint_stable_across_formatting_and_changes_with_content() -> None:
    a = parse_policy(BASE + "rules:\n- {id: r, effect: allow, match: {tool: x}}\n")
    b = parse_policy(
        "version: '1.0.0'\nschema_version: 1\nrules:\n  - match: {tool: x}\n    effect: allow\n    id: r\n"
    )
    c = parse_policy(BASE + "rules:\n- {id: r, effect: deny, match: {tool: x}}\n")
    assert policy_fingerprint(a) == policy_fingerprint(b)
    assert policy_fingerprint(a) != policy_fingerprint(c)
    assert policy_version_string(a).startswith("1.0.0@")


def test_lint_warnings() -> None:
    p = parse_policy(
        "schema_version: 1\nversion: v\ndefault: allow\nrules:\n"
        "- {id: all, effect: allow}\n"
        "- {id: re, effect: deny, match: {arguments: {a: {regex_search: '(a+)+$'}}}}\n"
    )
    w = " | ".join(lint_policy(p))
    assert "default is 'allow'" in w and "every tool" in w and "nested quantifiers" in w
    assert lint_policy(parse_policy(BASE)) == []
