from __future__ import annotations

from tools.priority_score import expected_value


def test_impact_floor_is_used_not_ceiling():
    low = expected_value("low", "hypothesis_supported")
    high = expected_value("high", "hypothesis_supported")
    assert high["score"] > low["score"]


def test_cost_reduces_priority():
    cheap = expected_value("high", "capability_confirmed", estimated_test_cost=1)
    expensive = expected_value("high", "capability_confirmed", estimated_test_cost=5)
    assert cheap["score"] > expensive["score"]


def test_score_does_not_claim_severity():
    result = expected_value("medium")
    assert "severity" not in result
    assert "cannot upgrade severity" in result["note"]
