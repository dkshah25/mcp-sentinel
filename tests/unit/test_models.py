import pytest
from pydantic import ValidationError

from sentinel.core.models import (
    Decision,
    PolicyDecision,
    ReasonCode,
    ToolCall,
    ToolIdentity,
    utc_now,
)

TOOL = ToolIdentity(server_id="fs", tool_name="read_file")


def test_models_are_frozen_and_forbid_extra() -> None:
    with pytest.raises(ValidationError):
        TOOL.tool_name = "x"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ToolIdentity(server_id="a", tool_name="b", bogus=1)  # type: ignore[call-arg]


def test_identity_requires_nonempty() -> None:
    with pytest.raises(ValidationError):
        ToolIdentity(server_id="", tool_name="x")


def test_tool_call_accepts_str_and_int_ids() -> None:
    assert ToolCall(request_id=7, tool=TOOL).request_id == 7
    assert ToolCall(request_id="abc", tool=TOOL).request_id == "abc"
    with pytest.raises(ValidationError):
        ToolCall(request_id=None, tool=TOOL)


def test_decision_requires_explanation() -> None:
    with pytest.raises(ValidationError):
        PolicyDecision(
            decision=Decision.DENY,
            reason_code=ReasonCode.DEFAULT_DENY,
            matched_rule=None,
            policy_version="1",
            tool=TOOL,
            explanation="",
        )


def test_decision_json_roundtrip() -> None:
    d = PolicyDecision(
        decision=Decision.REQUIRE_APPROVAL,
        reason_code=ReasonCode.APPROVAL_RULE,
        matched_rule="r1",
        policy_version="2",
        tool=TOOL,
        explanation="needs approval",
        log=True,
    )
    assert PolicyDecision.model_validate_json(d.model_dump_json()) == d
    assert d.model_dump(mode="json")["decision"] == "require_approval"


def test_utc_now_is_aware() -> None:
    assert utc_now().tzinfo is not None
    assert utc_now().utcoffset().total_seconds() == 0  # type: ignore[union-attr]
