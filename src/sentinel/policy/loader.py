"""Load, fingerprint and lint policies."""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import ValidationError

from sentinel.core.canonical import hash_json
from sentinel.core.errors import PolicyValidationError
from sentinel.core.yamlio import load_yaml_mapping
from sentinel.policy.schema import Policy

_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")


def parse_policy(text: str, *, source: str = "<string>") -> Policy:
    try:
        data = load_yaml_mapping(text, source=source)
    except ValueError as exc:
        raise PolicyValidationError(str(exc)) from exc
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        ]
        raise PolicyValidationError(
            f"{source}: invalid policy: " + "; ".join(problems), details={"problems": problems}
        ) from exc


def load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyValidationError(f"cannot read policy {path}: {exc}") from exc
    return parse_policy(text, source=str(path))


def policy_fingerprint(policy: Policy) -> str:
    """SHA-256 of the canonical policy content (stable across key order/formatting)."""
    return hash_json(policy.canonical_data())


def policy_version_string(policy: Policy) -> str:
    """Human version plus content hash prefix: identifies the exact policy content."""
    return f"{policy.version}@{policy_fingerprint(policy)[:12]}"


def lint_policy(policy: Policy) -> list[str]:
    """Non-fatal warnings about risky constructs."""
    warnings: list[str] = []
    if policy.default != "deny":
        warnings.append(f"default is {policy.default.value!r}; default-deny is recommended")
    for rule in policy.rules:
        m = rule.match
        unconstrained = m.server == "*" and m.tool == "*" and not m.arguments
        if rule.effect == "allow" and unconstrained:
            warnings.append(f"rule {rule.id!r}: allows every tool on every server")
        for name, c in m.arguments.items():
            for pattern in (c.regex, c.regex_search):
                if pattern and _NESTED_QUANTIFIER.search(pattern):
                    warnings.append(
                        f"rule {rule.id!r} argument {name!r}: regex has nested quantifiers "
                        "(possible catastrophic backtracking)"
                    )
    return warnings
