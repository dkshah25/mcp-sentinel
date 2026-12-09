"""Conservative path analysis for filesystem authorization.

Never uses string-prefix checks. A raw argument may be interpreted differently by the tool that
receives it (percent-decoding, backslash separators, Unicode compatibility forms, ``~``), so we
compute a bounded set of *interpretations*. Callers decide whether ANY or ALL interpretations must
satisfy a constraint (restrictive rules use ANY, permissive rules use ALL; see engine).

Limits (see KNOWN_LIMITATIONS): shell/env expansion is not modeled; Windows drive/UNC paths are
treated as unresolvable; symlink resolution only reflects the gateway host's filesystem and is
subject to time-of-check/time-of-use races.
"""

from __future__ import annotations

import contextlib
import os
import posixpath
import re
import unicodedata
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import unquote

from sentinel.core.errors import PolicyEvaluationError

MAX_PATH_LEN = 4096
MAX_VARIANTS = 16
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class PathInterpretations:
    """Absolute, normalized candidates for a raw path (possibly empty if unresolvable)."""

    raw: str
    resolved: tuple[str, ...]


def _variants(raw: str) -> list[str]:
    """Closure of {raw} under percent-decoding, backslash->slash and NFKC, bounded."""
    seen: dict[str, None] = {raw: None}
    frontier = [raw]
    for _ in range(3):
        nxt: list[str] = []
        for text in frontier:
            candidates = [
                unquote(text) if _PCT.search(text) else text,
                text.replace("\\", "/"),
                unicodedata.normalize("NFKC", text),
            ]
            for cand in candidates:
                if cand not in seen and len(seen) < MAX_VARIANTS:
                    seen[cand] = None
                    nxt.append(cand)
        frontier = nxt
        if not frontier:
            break
    return list(seen)


def normalize_absolute(path: str) -> str:
    """Lexically normalize an absolute POSIX path, collapsing a leading ``//``."""
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized


def _resolve_one(
    text: str, base: str | None, home: str | None, resolve_symlinks: bool
) -> str | None:
    if text.startswith("~"):
        if text != "~" and not text.startswith("~/"):
            return None  # ~user forms cannot be resolved
        if home is None:
            return None
        text = home.rstrip("/") + text[1:]
    if _WINDOWS_ABS.match(text) or text.startswith("\\\\"):
        return None
    if not text.startswith("/"):
        if base is None:
            return None
        text = base.rstrip("/") + "/" + text
    result = normalize_absolute(text)
    if resolve_symlinks:
        try:
            result = normalize_absolute(os.path.realpath(result))
        except (OSError, ValueError):
            return None
    return result


def interpret_path(
    value: str,
    *,
    base: str | None = None,
    home: str | None = None,
    resolve_symlinks: bool = True,
) -> PathInterpretations:
    """Compute absolute interpretations of ``value``.

    Raises ``PolicyEvaluationError`` (-> fail-closed deny) for NUL bytes in any interpretation
    and for over-long input, because the receiving tool's behavior is then unpredictable.
    """
    if len(value) > MAX_PATH_LEN:
        raise PolicyEvaluationError(f"path exceeds {MAX_PATH_LEN} characters")
    variants = _variants(value)
    if any("\x00" in v for v in variants):
        raise PolicyEvaluationError("path contains a NUL byte in at least one interpretation")
    resolved: dict[str, None] = {}
    for variant in variants:
        if not variant:
            continue
        out = _resolve_one(variant, base, home, resolve_symlinks)
        if out is not None:
            resolved[out] = None
    return PathInterpretations(raw=value, resolved=tuple(resolved))


def is_within(candidate: str, root: str, *, case_sensitive: bool = True) -> bool:
    """Component-wise containment (``root`` itself counts as within)."""
    cand = PurePosixPath(candidate).parts
    base = PurePosixPath(root).parts
    if not case_sensitive:
        cand = tuple(p.casefold() for p in cand)
        base = tuple(p.casefold() for p in base)
    return len(cand) >= len(base) and cand[: len(base)] == base


def resolve_root(root: str, *, resolve_symlinks: bool = True) -> str:
    """Normalize (and optionally symlink-resolve) a policy root directory."""
    out = normalize_absolute(root)
    if resolve_symlinks:
        with contextlib.suppress(OSError, ValueError):
            out = normalize_absolute(os.path.realpath(out))
    return out
