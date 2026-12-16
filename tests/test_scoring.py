"""Tests for the common risk scoring system (app/scoring.py)."""
from __future__ import annotations

import pytest

from app.scoring import (
    COMPLAINT_WEBSITE,
    DANGEROUS_THRESHOLD,
    HELPLINE_NUMBER,
    RISK_DANGEROUS,
    RISK_SAFE,
    RISK_SUSPICIOUS,
    SAFE_THRESHOLD,
    build_result,
    clamp_score,
    combine_rule_and_ml,
    level_from_score,
)


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, RISK_SAFE),
        (15, RISK_SAFE),
        (29, RISK_SAFE),
        (30, RISK_SUSPICIOUS),
        (50, RISK_SUSPICIOUS),
        (69, RISK_SUSPICIOUS),
        (70, RISK_DANGEROUS),
        (85, RISK_DANGEROUS),
        (100, RISK_DANGEROUS),
    ],
)
def test_level_thresholds(score, expected):
    assert SAFE_THRESHOLD == 30
    assert DANGEROUS_THRESHOLD == 70
    assert level_from_score(score) == expected


def test_clamp_score_handles_bad_and_out_of_range_values():
    assert clamp_score(-20) == 0
    assert clamp_score(150) == 100
    assert clamp_score("42") == 42
    assert clamp_score(None) == 0
    assert clamp_score("not-a-number") == 0


def test_combine_rule_and_ml_weighting():
    # Without an ML model the rule score is used unchanged.
    assert combine_rule_and_ml(52, None) == 52
    # 65% rules + 35% model estimate.
    assert combine_rule_and_ml(100, 0.0) == 65
    assert combine_rule_and_ml(0, 1.0) == 35
    assert combine_rule_and_ml(80, 0.2) == 59  # 52 + 7
    assert combine_rule_and_ml(0, 0.0) == 0
    # Probabilities outside 0..1 are clamped.
    assert combine_rule_and_ml(0, 2.5) == 35
    assert combine_rule_and_ml(100, -1) == 65


def test_build_result_safe_structure():
    result = build_result(10, reasons=["Reason A"], recommendations=["Tip A"])
    assert result["risk_level"] == RISK_SAFE
    assert result["risk_score"] == 10
    assert result["reasons"] == ["Reason A"]
    assert result["recommendations"] == ["Tip A"]
    assert result["detection_method"] == ["Rule-based analysis"]
    assert "helpline" not in result


def test_build_result_dangerous_adds_helpline_and_report_advice():
    result = build_result(85, reasons=["Bad sign"], recommendations=["Do not pay"])
    assert result["risk_level"] == RISK_DANGEROUS
    assert result["risk_score"] == 85
    assert result["helpline"]["number"] == HELPLINE_NUMBER == "1930"
    assert result["helpline"]["website"] == COMPLAINT_WEBSITE
    joined = " ".join(result["recommendations"])
    assert "1930" in joined
    assert "cybercrime.gov.in" in joined


def test_build_result_deduplicates_and_defaults():
    result = build_result(500, reasons=["Same", "Same", "  "], recommendations=[])
    assert result["risk_score"] == 100
    assert result["risk_level"] == RISK_DANGEROUS
    assert result["reasons"] == ["Same"]
    # Dangerous results always get the report advice (1930 / cybercrime.gov.in).
    joined = " ".join(result["recommendations"])
    assert "1930" in joined and "cybercrime.gov.in" in joined


def test_build_result_default_safe_advice():
    result = build_result(5, reasons=[], recommendations=[])
    assert result["risk_level"] == RISK_SAFE
    assert any("never share" in tip.lower() for tip in result["recommendations"])


def test_build_result_extra_does_not_overwrite_core_keys():
    result = build_result(5, extra={"risk_level": "HACKED", "details": {"a": 1}})
    assert result["risk_level"] == RISK_SAFE
    assert result["details"] == {"a": 1}
