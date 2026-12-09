import pytest

from sentinel.core import errors


def test_codes_are_unique_and_stable() -> None:
    classes = [
        errors.SentinelError,
        errors.ConfigError,
        errors.PolicyError,
        errors.PolicyValidationError,
        errors.PolicyEvaluationError,
        errors.ProtocolError,
        errors.UpstreamError,
        errors.EvidenceError,
        errors.ApprovalError,
    ]
    codes = [c.code for c in classes]
    assert len(codes) == len(set(codes))
    assert errors.ConfigError.code == "CONFIG_ERROR"


def test_to_dict_and_details() -> None:
    err = errors.ConfigError("bad", details={"k": 1})
    assert err.to_dict() == {"code": "CONFIG_ERROR", "message": "bad", "details": {"k": 1}}
    assert str(err) == "bad"


def test_policy_subclasses_share_exit_code() -> None:
    assert errors.PolicyValidationError.exit_code == errors.ExitCode.POLICY_INVALID
    assert issubclass(errors.PolicyEvaluationError, errors.PolicyError)


def test_exit_codes_distinct() -> None:
    values = [e.value for e in errors.ExitCode]
    assert len(values) == len(set(values))
    assert errors.ExitCode.OK.value == 0


def test_errors_are_exceptions() -> None:
    with pytest.raises(errors.SentinelError):
        raise errors.UpstreamError("x")
