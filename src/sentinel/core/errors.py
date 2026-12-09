"""Error taxonomy with stable machine-readable codes and CLI exit codes."""

from __future__ import annotations

import enum
from typing import Any


class ExitCode(enum.IntEnum):
    """Process exit codes used by the CLI."""

    OK = 0
    FAILURE = 1
    USAGE = 2
    CONFIG = 3
    POLICY_INVALID = 4
    POLICY_TEST_FAILED = 5
    EVIDENCE = 6
    UPSTREAM = 7


class SentinelError(Exception):
    """Base class. Subclasses define a stable ``code`` and ``exit_code``."""

    code: str = "SENTINEL_ERROR"
    exit_code: ExitCode = ExitCode.FAILURE

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


class ConfigError(SentinelError):
    code = "CONFIG_ERROR"
    exit_code = ExitCode.CONFIG


class PolicyError(SentinelError):
    code = "POLICY_ERROR"
    exit_code = ExitCode.POLICY_INVALID


class PolicyValidationError(PolicyError):
    code = "POLICY_INVALID"


class PolicyEvaluationError(PolicyError):
    code = "POLICY_EVALUATION_ERROR"


class ProtocolError(SentinelError):
    code = "PROTOCOL_ERROR"


class UpstreamError(SentinelError):
    code = "UPSTREAM_ERROR"
    exit_code = ExitCode.UPSTREAM


class EvidenceError(SentinelError):
    code = "EVIDENCE_ERROR"
    exit_code = ExitCode.EVIDENCE


class ApprovalError(SentinelError):
    code = "APPROVAL_ERROR"
