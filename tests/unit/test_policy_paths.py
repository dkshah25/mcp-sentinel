import os
from pathlib import Path

import pytest

from sentinel.core.errors import PolicyEvaluationError
from sentinel.policy.paths import interpret_path, is_within, normalize_absolute


def test_is_within_is_component_wise_not_prefix() -> None:
    assert is_within("/srv/docs/a.txt", "/srv/docs")
    assert is_within("/srv/docs", "/srv/docs")
    assert not is_within("/srv/docs-evil/a.txt", "/srv/docs")  # naive startswith would pass
    assert not is_within("/srv", "/srv/docs")


def test_case_insensitive_option() -> None:
    assert not is_within("/SRV/Docs/a", "/srv/docs")
    assert is_within("/SRV/Docs/a", "/srv/docs", case_sensitive=False)


def test_normalize_collapses_dotdot_and_double_leading_slash() -> None:
    assert normalize_absolute("/srv/docs/../../etc/passwd") == "/etc/passwd"
    assert normalize_absolute("//etc/passwd") == "/etc/passwd"
    assert normalize_absolute("///etc//passwd") == "/etc/passwd"


def test_relative_needs_base() -> None:
    assert interpret_path("a.txt", resolve_symlinks=False).resolved == ()
    got = interpret_path("a.txt", base="/srv/docs", resolve_symlinks=False).resolved
    assert got == ("/srv/docs/a.txt",)


def test_percent_encoding_variants() -> None:
    r = interpret_path("/srv/docs/%2e%2e/%2e%2e/etc/passwd", resolve_symlinks=False)
    assert "/etc/passwd" in r.resolved
    assert "/srv/docs/%2e%2e/%2e%2e/etc/passwd" in r.resolved  # literal interpretation kept


def test_double_encoding() -> None:
    r = interpret_path("/srv/docs/%252e%252e/etc/passwd", resolve_symlinks=False)
    assert "/srv/etc/passwd" in r.resolved


def test_backslash_and_unicode_variants() -> None:
    assert "/etc/passwd" in interpret_path("/srv/..\\etc/passwd", resolve_symlinks=False).resolved
    fullwidth = "/srv/docs/\uff0e\uff0e/etc"  # fullwidth dots, NFKC -> ..
    assert "/srv/etc" in interpret_path(fullwidth, resolve_symlinks=False).resolved


def test_tilde_expansion_only_with_home() -> None:
    assert interpret_path("~/x", resolve_symlinks=False).resolved == ()
    assert interpret_path("~/x", home="/home/u", resolve_symlinks=False).resolved == ("/home/u/x",)
    assert interpret_path("~root/x", home="/home/u", resolve_symlinks=False).resolved == ()


def test_windows_paths_unresolvable() -> None:
    assert interpret_path("C:\\Windows\\x", base="/b", resolve_symlinks=False).resolved == ()
    assert interpret_path("C:/Windows/x", base="/b", resolve_symlinks=False).resolved == ()


def test_nul_byte_in_any_interpretation_raises() -> None:
    with pytest.raises(PolicyEvaluationError, match="NUL"):
        interpret_path("/srv/docs/a\x00.txt")
    with pytest.raises(PolicyEvaluationError, match="NUL"):
        interpret_path("/srv/docs/a.txt%00/../../etc/passwd")


def test_overlong_path_raises() -> None:
    with pytest.raises(PolicyEvaluationError, match="exceeds"):
        interpret_path("/" + "a" * 5000)


def test_symlink_resolution(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("x")
    try:
        os.symlink(outside, root / "link")
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("OS does not permit unprivileged symlinks")
        raise
    target = str(root / "link" / "secret.txt")
    resolved = interpret_path(target, resolve_symlinks=True).resolved
    assert resolved == (str((outside / "secret.txt").resolve()),)
    assert interpret_path(target, resolve_symlinks=False).resolved == (target,)
