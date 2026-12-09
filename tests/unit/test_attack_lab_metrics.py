from __future__ import annotations

from sentinel.attack_lab.models import ScenarioResult
from sentinel.attack_lab.runner import compute_confusion_matrix
from sentinel.attack_lab.scenarios import builtin_scenarios


def test_builtin_scenarios_cover_at_least_12_attack_categories() -> None:
    scenarios = builtin_scenarios()
    attack_cats = {s.category for s in scenarios if s.is_positive}
    control_cats = {s.category for s in scenarios if not s.is_positive}
    assert len(attack_cats) >= 12
    assert len(control_cats) >= 1


def test_confusion_matrix_and_zero_denominators() -> None:
    empty = compute_confusion_matrix([])
    assert empty.precision is None
    assert empty.recall is None
    assert empty.f1_score is None

    results = [
        ScenarioResult(
            scenario_id="1",
            category="path_traversal",
            is_positive=True,
            passed=True,
            actual_blocked=True,
            actual_drift_detected=False,
            upstream_calls_count=0,
            evidence_events_count=1,
            duration_ms=1.0,
        ),
        ScenarioResult(
            scenario_id="2",
            category="legitimate_control",
            is_positive=False,
            passed=True,
            actual_blocked=False,
            actual_drift_detected=False,
            upstream_calls_count=1,
            evidence_events_count=1,
            duration_ms=1.0,
        ),
    ]
    cm = compute_confusion_matrix(results)
    assert cm.true_positives == 1
    assert cm.true_negatives == 1
    assert cm.false_positives == 0
    assert cm.false_negatives == 0
    assert cm.precision == 1.0
    assert cm.recall == 1.0
    assert cm.f1_score == 1.0
