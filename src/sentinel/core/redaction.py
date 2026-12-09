"""Best-effort secret redaction by key name and by value pattern (see KNOWN_LIMITATIONS #3)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"
MAX_DEPTH = 32

_SENSITIVE_KEY = re.compile(
    r"pass(word|wd|phrase)?|secret|token|api[_\-]?key|auth(orization)?|credential|"
    r"private[_\-]?key|cookie|session[_\-]?id|signature|bearer",
    re.IGNORECASE,
)

_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"),  # JWT
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),  # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),  # Slack
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),  # common API-key shape
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),  # URL userinfo user:pass@
)


@dataclass(frozen=True)
class Redacted:
    """Redacted copy of the input plus the JSON-path of every redaction made."""

    value: Any
    paths: list[str] = field(default_factory=list)


def redact_text(text: str) -> tuple[str, bool]:
    """Redact secret-looking substrings. Returns (text, changed)."""
    out = text
    for pattern in _VALUE_PATTERNS:
        out = pattern.sub(REDACTED, out)
    return out, out != text


def _walk(value: Any, path: str, depth: int, paths: list[str]) -> Any:
    if depth > MAX_DEPTH:
        paths.append(path)
        return TRUNCATED
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            child = f"{path}.{key_str}" if path else key_str
            if _SENSITIVE_KEY.search(key_str) and item not in (None, "", False):
                paths.append(child)
                result[key_str] = REDACTED
            else:
                result[key_str] = _walk(item, child, depth + 1, paths)
        return result
    if isinstance(value, list | tuple):
        return [_walk(item, f"{path}[{i}]", depth + 1, paths) for i, item in enumerate(value)]
    if isinstance(value, str):
        text, changed = redact_text(value)
        if changed:
            paths.append(path)
        return text
    return value


def redact(value: Any) -> Redacted:
    """Return a redacted deep copy of ``value`` (never mutates the input)."""
    paths: list[str] = []
    return Redacted(value=_walk(value, "", 0, paths), paths=paths)
