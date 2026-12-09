"""Security regression tests for filesystem authorization (requirements 11-12)."""

import os
from pathlib import Path

import pytest

from sentinel.core.models import Decision, ReasonCode, ToolCall, ToolIdentity
from sentinel.policy.engine import PolicyEngine
from sentinel.policy.loader import parse_policy


def ev(policy: PolicyEngine, **args: object) -> Decision:
    c = ToolCall(
        request_id=1, tool=ToolIdentity(server_id="fs", tool_name="read_file"), arguments=dict(args)
    )
    return policy.evaluate(c).decision


def allow_engine(root: str, symlinks: bool = False, extra: str = "") -> PolicyEngine:
    return PolicyEngine(
        parse_policy(
            f"schema_version: 1\nversion: '1'\nresolve_symlinks: {str(symlinks).lower()}\n{extra}"
            f"rules:\n- id: r\n  effect: allow\n  match:\n    tool: read_file\n    arguments:\n      path: {{path_within: [{root}]}}\n"
        )
    )


@pytest.mark.parametrize(
    "path",
    [
        "/srv/docs/a.txt",
        "/srv/docs/sub/../b.txt",
        "/srv/docs//c.txt",
        "/srv/docs",
    ],
)
def test_legitimate_paths_allowed(path: str) -> None:
    assert ev(allow_engine("/srv/docs"), path=path) is Decision.ALLOW


@pytest.mark.parametrize(
    "path",
    [
        "/srv/docs/../../etc/passwd",  # traversal
        "/srv/docs-evil/a.txt",  # prefix-confusion
        "/srv/docsX",
        "/srv/docs/%2e%2e/%2e%2e/etc/passwd",  # percent-encoded traversal
        "/srv/docs/%252e%252e/etc/passwd",  # double-encoded
        "/srv/docs/..%2fsecret",
        "/srv/docs/..\\..\\etc\\passwd",  # backslash separators
        "/srv/docs/\uff0e\uff0e/etc/passwd",  # fullwidth dots (NFKC)
        "//etc/passwd",  # leading double slash
        "relative/path.txt",  # unprovable without path_base
        "~/.ssh/id_rsa",  # tilde without path_home
        "/SRV/docs/a.txt",  # case differs (case-sensitive default)
        "",
        "C:\\Windows\\system32",
    ],
)
def test_escapes_not_allowed(path: str) -> None:
    assert ev(allow_engine("/srv/docs"), path=path) is Decision.DENY


@pytest.mark.parametrize("path", ["/srv/docs/a\x00.txt", "/srv/docs/a.txt%00/../../etc/passwd"])
def test_nul_byte_fails_closed_with_evaluation_error(path: str) -> None:
    e = allow_engine("/srv/docs")
    c = ToolCall(
        request_id=1,
        tool=ToolIdentity(server_id="fs", tool_name="read_file"),
        arguments={"path": path},
    )
    d = e.evaluate(c)
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR


def test_non_string_and_list_paths() -> None:
    e = allow_engine("/srv/docs")
    assert ev(e, path=123) is Decision.DENY
    assert ev(e, path=["/srv/docs/a", "/srv/docs/b"]) is Decision.ALLOW
    assert ev(e, path=["/srv/docs/a", "/etc/passwd"]) is Decision.DENY  # ALL elements must pass
    assert ev(e, path=[]) is Decision.DENY


def test_deny_rule_catches_any_interpretation_even_under_default_allow() -> None:
    e = PolicyEngine(
        parse_policy(
            "schema_version: 1\nversion: '1'\ndefault: allow\nresolve_symlinks: false\nrules:\n"
            "- {id: no-etc, effect: deny, match: {arguments: {path: {path_within: [/etc]}}}}\n"
        )
    )
    for bad in (
        "/etc/passwd",
        "//etc/passwd",
        "/srv/%2e%2e/etc/passwd",
        "/srv/..\\etc/passwd",
        "/etc/../etc/shadow",
    ):
        assert ev(e, path=bad) is Decision.DENY, bad
    assert ev(e, path="/etcetera/ok") is Decision.ALLOW  # not a prefix match
    assert ev(e, path=["/ok", "/etc/passwd"]) is Decision.DENY  # ANY element


def test_path_not_within_denies_unprovable_and_outside() -> None:
    e = PolicyEngine(
        parse_policy(
            "schema_version: 1\nversion: '1'\ndefault: allow\nresolve_symlinks: false\nrules:\n"
            "- {id: sandbox, effect: deny, match: {arguments: {path: {path_not_within: [/sandbox]}}}}\n"
        )
    )
    assert ev(e, path="/sandbox/a") is Decision.ALLOW
    assert ev(e, path="/sandbox/../etc") is Decision.DENY
    assert ev(e, path="relative") is Decision.DENY  # unprovable -> treated as outside
    assert ev(e, path=42) is Decision.DENY
    assert ev(e, path="/sandbox/%2e%2e/etc") is Decision.DENY  # one interpretation escapes


def test_path_base_and_home_make_relative_paths_provable() -> None:
    e = allow_engine("/srv/docs", extra="path_base: /srv/docs\npath_home: /srv/docs/home\n")
    assert ev(e, path="notes.txt") is Decision.ALLOW
    assert ev(e, path="../secret") is Decision.DENY
    assert ev(e, path="~/x") is Decision.ALLOW


def _symlink_or_skip(src: Path, dst: Path) -> None:
    try:
        os.symlink(src, dst)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("OS does not permit unprivileged symlinks")
        raise


def test_symlink_escape_blocked_only_when_resolving(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret").write_text("s")
    _symlink_or_skip(outside, root / "escape")
    target = str(root / "escape" / "secret")
    assert ev(allow_engine(str(root), symlinks=True), path=target) is Decision.DENY
    # Documented limitation: without symlink resolution the lexical path looks inside the root.
    assert ev(allow_engine(str(root), symlinks=False), path=target) is Decision.ALLOW


def test_symlinked_root_itself_is_resolved(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "f").write_text("x")
    link = tmp_path / "link"
    _symlink_or_skip(real, link)
    assert ev(allow_engine(str(link), symlinks=True), path=str(real / "f")) is Decision.ALLOW
    assert ev(allow_engine(str(link), symlinks=True), path=str(link / "f")) is Decision.ALLOW
