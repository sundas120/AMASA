"""Adjusted (triage) risk: noise/absence/single-engine downweighting."""
from amasa.demo import build_demo_job
from amasa.risk import (NOISE_FLOOR_RULES, compute_risk, health_score,
                        triage_weight)


def test_noise_floor_uncorroborated_downweighted():
    assert triage_weight(0.8, 1, True) < 0.3
    assert triage_weight(0.8, 2, True) > triage_weight(0.8, 1, True)


def test_absence_and_single_engine_count_less():
    assert triage_weight(0.55, 1, False) < triage_weight(0.8, 1, False)
    assert triage_weight(0.8, 1, False) < triage_weight(0.8, 2, False)
    assert triage_weight(0.8, 2, False) < triage_weight(0.8, 3, False)


def test_two_numbers_and_adjusted_health():
    risk = compute_risk(build_demo_job())
    assert risk["raw_pattern_risk"] == risk["job_risk_score"]
    assert 0 <= risk["adjusted_risk_score"] <= risk["raw_pattern_risk"]
    assert risk["adjusted_health"] >= risk["raw_pattern_health"]
    assert "noise" in risk["scoring_explanation"]
    for f in risk["findings"]:
        assert f["adjusted_risk"] <= f["composite_risk"] * 1.1
        assert f["noise_floor_rule"] == (f["rule_id"] in NOISE_FLOOR_RULES)


def test_health_calibration_anchors():
    # Old formula divided by all-110-rules penalty (406): every real app
    # scored 93-99. Anchors from the 2026-12-27 retest distribution.
    assert health_score(0) == 100
    assert health_score(10) == 80
    assert health_score(20) == 67
    assert health_score(40) == 50
    assert health_score(80) == 33
    penalties = [0, 2, 4, 8, 12, 16, 20, 28, 40, 67, 120, 406]
    scores = [health_score(p) for p in penalties]
    assert scores == sorted(scores, reverse=True)
    assert len(set(scores)) == len(scores)  # actually separates apps
    assert 0 <= scores[-1] < 10


def test_demo_health_not_inflated():
    risk = compute_risk(build_demo_job())
    assert risk["adjusted_health"] < 90
    assert risk["raw_pattern_health"] < risk["adjusted_health"]
