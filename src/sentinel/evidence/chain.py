"""Hash-chain generation and verification for evidence events."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.canonical import hash_json
from sentinel.evidence.models import GENESIS_HASH, EvidenceEvent


class ChainVerificationResult(BaseModel):
    """Result of verifying an evidence hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_events: int
    errors: list[str] = Field(default_factory=list)


def compute_event_hash(payload: dict[str, Any]) -> str:
    """Compute the SHA-256 hash of a canonical event payload."""
    return hash_json(payload)


def verify_chain(events: Sequence[EvidenceEvent]) -> ChainVerificationResult:
    """Verify sequence continuity, previous-hash linkage, and content hashes."""
    errors: list[str] = []
    expected_prev = GENESIS_HASH

    for idx, event in enumerate(events, start=1):
        if event.seq != idx:
            errors.append(
                f"sequence gap or reorder at position {idx}: "
                f"expected seq={idx}, got seq={event.seq}"
            )
        if event.prev_hash != expected_prev:
            errors.append(
                f"broken prev_hash link at seq={event.seq} ({event.event_id}): "
                f"expected {expected_prev[:12]}..., got {event.prev_hash[:12]}..."
            )
        actual_hash = compute_event_hash(event.canonical_payload())
        if event.event_hash != actual_hash:
            errors.append(
                f"content hash mismatch at seq={event.seq} ({event.event_id}): "
                f"expected {actual_hash[:12]}..., got {event.event_hash[:12]}..."
            )
        expected_prev = event.event_hash

    return ChainVerificationResult(
        valid=not errors,
        checked_events=len(events),
        errors=errors,
    )
