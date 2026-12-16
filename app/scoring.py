"""
Common risk scoring system used by all ScamShield modules.

EVERY module returns the same dictionary structure:

    {
        "risk_level": "SAFE" | "SUSPICIOUS" | "DANGEROUS",
        "risk_score": <int 0..100>,
        "reasons": [str, ...],
        "recommendations": [str, ...],
        "detection_method": [str, ...],
    }

Scoring rules (documented method, same for every module):
  - Rules give a rule_score between 0 and 100 (sum of fixed clue weights).
  - When a machine-learning model is used for the module, the final score is:
        final = round(0.65 * rule_score + 0.35 * (ml_probability * 100))
    The ML probability is a MODEL ESTIMATE (how often similar training
    examples were labelled fraudulent). It is NOT a verified probability that
    this particular item is fraud.
  - If no ML model is available, the rule_score is used directly.
  - Thresholds: 0-29 SAFE, 30-69 SUSPICIOUS, 70-100 DANGEROUS.
"""
from __future__ import annotations

SAFE_THRESHOLD = 30
DANGEROUS_THRESHOLD = 70

RISK_SAFE = "SAFE"
RISK_SUSPICIOUS = "SUSPICIOUS"
RISK_DANGEROUS = "DANGEROUS"

RULE_WEIGHT = 0.65
ML_WEIGHT = 0.35

HELPLINE_NUMBER = "1930"
HELPLINE_TEXT = "Indian Cyber Crime Helpline: 1930"
COMPLAINT_WEBSITE = "https://cybercrime.gov.in/"

DEFAULT_SAFE_ADVICE = (
    "Stay alert online: never share OTPs, passwords, PINs or payment details with anyone."
)


def clamp_score(score) -> int:
    """Convert any numeric score to an integer between 0 and 100."""
    try:
        value = int(round(float(score)))
    except (TypeError, ValueError):
        value = 0
    return max(0, min(100, value))


def level_from_score(score) -> str:
    """Map a 0-100 score to SAFE / SUSPICIOUS / DANGEROUS."""
    value = clamp_score(score)
    if value >= DANGEROUS_THRESHOLD:
        return RISK_DANGEROUS
    if value >= SAFE_THRESHOLD:
        return RISK_SUSPICIOUS
    return RISK_SAFE


def combine_rule_and_ml(
    rule_score,
    ml_probability=None,
    rule_weight: float = RULE_WEIGHT,
    ml_weight: float = ML_WEIGHT,
) -> int:
    """Combine the rule-based score with an optional ML model probability.

    rule_score      : 0-100 points from transparent rules.
    ml_probability  : 0.0-1.0 model probability of the 'scam/malicious' class,
                      or None when no ML model is used.
    """
    rule_value = clamp_score(rule_score)
    if ml_probability is None:
        return rule_value
    try:
        prob = float(ml_probability)
    except (TypeError, ValueError):
        return rule_value
    prob = max(0.0, min(1.0, prob))
    ml_score = prob * 100.0
    total_weight = rule_weight + ml_weight
    combined = (rule_value * rule_weight + ml_score * ml_weight) / total_weight
    return clamp_score(combined)


def _clean_unique(items) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items or []:
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def build_result(
    score,
    reasons=None,
    recommendations=None,
    detection_method=None,
    extra: dict | None = None,
) -> dict:
    """Build the standard result dictionary shared by all checkers."""
    risk_score = clamp_score(score)
    risk_level = level_from_score(risk_score)

    reasons_list = _clean_unique(reasons)
    recommendations_list = _clean_unique(recommendations)
    methods_list = _clean_unique(detection_method)
    if not methods_list:
        methods_list = ["Rule-based analysis"]

    if risk_level == RISK_DANGEROUS:
        report_advice = (
            f"Report this immediately: call {HELPLINE_TEXT} or file a complaint at {COMPLAINT_WEBSITE}"
        )
        recommendations_list = _clean_unique(recommendations_list + [report_advice])
    if not recommendations_list:
        recommendations_list = [DEFAULT_SAFE_ADVICE]

    result = {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "reasons": reasons_list,
        "recommendations": recommendations_list,
        "detection_method": methods_list,
    }
    if risk_level == RISK_DANGEROUS:
        result["helpline"] = {
            "text": HELPLINE_TEXT,
            "number": HELPLINE_NUMBER,
            "website": COMPLAINT_WEBSITE,
        }
    if extra:
        for key, value in extra.items():
            if key not in result:
                result[key] = value
    return result
