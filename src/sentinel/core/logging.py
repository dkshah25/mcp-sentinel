"""Structured, redacting, stderr-only logging (ADR-008).

stdout is reserved for MCP protocol traffic in stdio mode, so this module never writes to it.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, Literal, TextIO

from sentinel.core.errors import ConfigError
from sentinel.core.redaction import redact, redact_text

LOGGER_NAME = "sentinel"
_STANDARD_ATTRS = frozenset(
    logging.LogRecord("x", 0, "x", 0, "x", None, None).__dict__.keys() | {"message", "asctime"}
)


def get_logger(name: str | None = None) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)


def _extras(record: logging.LogRecord) -> dict[str, Any]:
    raw = {k: v for k, v in record.__dict__.items() if k not in _STANDARD_ATTRS}
    redacted = redact(raw).value
    return redacted if isinstance(redacted, dict) else {}


def _message(record: logging.LogRecord, formatter: logging.Formatter) -> str:
    text, _ = redact_text(record.getMessage())
    if record.exc_info:
        exc, _ = redact_text(formatter.formatException(record.exc_info))
        text = f"{text}\n{exc}"
    return text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": _message(record, self),
        }
        payload.update(_extras(record))
        return json.dumps(payload, default=str, sort_keys=False)


class TextFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = f"{ts} {record.levelname:<7} {record.name}: {_message(record, self)}"
        extras = _extras(record)
        if extras:
            line += " " + " ".join(f"{k}={v!r}" for k, v in extras.items())
        return line


def configure_logging(
    level: str = "INFO",
    fmt: Literal["json", "text"] = "json",
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure the ``sentinel`` logger. Refuses stdout. Idempotent (replaces handlers)."""
    target = stream if stream is not None else sys.stderr
    if target is sys.stdout or target is getattr(sys, "__stdout__", object()):
        raise ConfigError("logging to stdout is forbidden: stdout is reserved for MCP traffic")
    numeric = logging.getLevelName(level.upper())
    if not isinstance(numeric, int):
        raise ConfigError(f"invalid log level: {level!r}")
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(target)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    logger.addHandler(handler)
    logger.setLevel(numeric)
    logger.propagate = False
    return logger
