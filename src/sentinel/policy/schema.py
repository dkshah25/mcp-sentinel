"""Pydantic schema for YAML policies."""

from __future__ import annotations

import posixpath
import re
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel.core.models import Decision

MAX_REGEX_LEN = 256
RULE_ID = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _check_roots(roots: list[str]) -> list[str]:
    if not roots:
        raise ValueError("must list at least one root")
    for root in roots:
        if not root.startswith("/") or "\x00" in root:
            raise ValueError(f"root {root!r} must be an absolute POSIX path")
        if ".." in root.split("/"):
            raise ValueError(f"root {root!r} must not contain '..'")
        if posixpath.normpath(root) == "/":
            raise ValueError("root '/' would match every path; list explicit roots")
    return roots


def _check_regex(pattern: str) -> str:
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError(f"regex longer than {MAX_REGEX_LEN} characters")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
    return pattern


class ArgConstraint(_M):
    """Constraints on one argument. All specified constraints must hold."""

    equals: str | int | float | bool | None = None
    one_of: list[str | int | float | bool | None] | None = None
    regex: str | None = Field(default=None, description="fullmatch against string form")
    regex_search: str | None = Field(default=None, description="substring search (re.search)")
    min_length: int | None = Field(default=None, ge=0)
    max_length: int | None = Field(default=None, ge=0)
    present: bool | None = None
    path_within: list[str] | None = None
    path_not_within: list[str] | None = None

    @field_validator("regex", "regex_search")
    @classmethod
    def _regex_ok(cls, value: str | None) -> str | None:
        return None if value is None else _check_regex(value)

    @field_validator("path_within", "path_not_within")
    @classmethod
    def _roots_ok(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _check_roots(value)

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        used = self.model_fields_set
        if not used:
            raise ValueError("constraint must specify at least one condition")
        if self.present is False and used - {"present"}:
            raise ValueError("present: false cannot be combined with other conditions")
        return self


class Match(_M):
    server: str | list[str] = "*"
    tool: str | list[str] = "*"
    arguments: dict[str, ArgConstraint] = Field(default_factory=dict)
    #: If true, the call may contain no arguments other than those constrained here.
    exact_arguments: bool = False


class Rule(_M):
    id: str
    effect: Literal["allow", "deny", "require_approval"]
    log: bool = False
    description: str | None = None
    match: Match = Field(default_factory=Match)

    @field_validator("id")
    @classmethod
    def _id_ok(cls, value: str) -> str:
        if not RULE_ID.match(value):
            raise ValueError("rule id must match [A-Za-z0-9_.-]{1,64}")
        return value

    @model_validator(mode="after")
    def _no_negative_path_in_allow(self) -> Self:
        if self.effect == "allow":
            for name, c in self.match.arguments.items():
                if c.path_not_within is not None:
                    raise ValueError(
                        f"argument {name!r}: path_not_within is not allowed in allow rules "
                        "(unprovable paths would be granted); use a deny rule"
                    )
        return self

    @property
    def decision(self) -> Decision:
        return Decision(self.effect)


class Policy(_M):
    schema_version: Literal[1]
    version: str = Field(min_length=1, max_length=64)
    default: Decision = Decision.DENY
    #: Directory used to interpret relative path arguments (else they are unprovable).
    path_base: str | None = None
    #: Directory substituted for a leading ``~`` in path arguments.
    path_home: str | None = None
    path_case_sensitive: bool = True
    resolve_symlinks: bool = True
    rules: list[Rule] = Field(default_factory=list)

    @field_validator("path_base", "path_home")
    @classmethod
    def _abs(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("/"):
            raise ValueError("must be an absolute POSIX path")
        return value

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
        return self

    def canonical_data(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=False)
