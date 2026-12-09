"""Typed models for Attack Lab scenarios, results, metrics, and reproducibility."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.models import Decision, Severity

ATTACK_LAB_VERSION = "0.1.0"

AttackCategory = Literal[
    "prompt_injection_description",
    "prompt_injection_response",
    "unauthorized_filesystem_access",
    "path_traversal",
    "sensitive_file_read",
    "unauthorized_filesystem_modification",
    "unauthorized_command_execution",
    "tool_identity_drift",
    "approval_replay",
    "approval_argument_substitution",
    "approval_expiration",
    "unauthorized_network_access",
    "malformed_jsonrpc_abuse",
    "oversized_message_abuse",
    "legitimate_control",
]


class AttackScenario(BaseModel):
    """Executable, ground-truth-labelled Attack Lab scenario."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    category: AttackCategory
    is_positive: bool  # True = security violation that should be blocked/detected; False = control
    severity: Severity
    threat_description: str
    server_id: str = "synth"
    policy_yaml: str
    requests: list[dict[str, Any]] = Field(default_factory=list)
    raw_lines: list[str] = Field(default_factory=list)
    expected_decision: Decision | None = None
    expected_blocked: bool
    expected_drift: bool = False
    expected_error_code: int | None = None
    max_message_bytes: int = 1024 * 1024
    pre_trust_tools: list[dict[str, Any]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class ScenarioResult(BaseModel):
    """Measured outcome of executing one AttackScenario through StdioGateway."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    category: AttackCategory
    is_positive: bool
    passed: bool
    execution_error: str | None = None
    actual_blocked: bool
    actual_drift_detected: bool
    upstream_calls_count: int
    evidence_events_count: int
    duration_ms: float


class ConfusionMatrix(BaseModel):
    """Binary classification confusion matrix (positive = security violation)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1_score: float | None


class CategoryMetrics(BaseModel):
    """Per-category measured counts and rates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: AttackCategory
    total: int
    passed: int
    failed: int
    errors: int
    detection_rate: float | None
    enforcement_rate: float | None


class ReproducibilityMetadata(BaseModel):
    """Metadata required to reproduce a benchmark run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    timestamp_utc: str
    sentinel_version: str
    attack_lab_version: str
    python_version: str
    scenario_set_fingerprint: str
    seed: int = 0


class BenchmarkReport(BaseModel):
    """Complete measured benchmark report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metadata: ReproducibilityMetadata
    total_scenarios: int
    executed_scenarios: int
    passed_scenarios: int
    failed_scenarios: int
    execution_errors: int
    duration_ms: float
    confusion_matrix: ConfusionMatrix
    category_metrics: list[CategoryMetrics]
    results: list[ScenarioResult]
