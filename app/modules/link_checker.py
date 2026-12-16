"""
MODULE 1 - LINK CHECKER

Identifies potentially fraudulent websites and phishing links using:
  1. Rule-based URL analysis (transparent, explained reasons)
  2. URL feature extraction (utils/features.py)
  3. A Random Forest classifier trained by train.py (if the model exists)

Security notes:
  - The URL is NEVER visited and no network request is made.
  - HTTPS is NOT treated as proof that a site is safe.
"""
from __future__ import annotations

import re

from app.scoring import build_result, combine_rule_and_ml
from utils.features import (
    FEATURE_NAMES,
    SHORTENER_DOMAINS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    extract_url_features,
    find_brand_impersonation,
    is_ip_address,
    parse_url,
    registrable_domain,
)
from utils.ml_utils import load_model_artifact, positive_class_probability

MODEL_FILENAME = "url_model.joblib"

BRAND_ACTION_WORDS = {
    "kyc", "verify", "verification", "login", "signin", "update", "account",
    "otp", "payment", "pay", "refund", "offer", "cashback", "reward", "bonus",
    "blocked", "suspend", "unblock", "secure", "wallet", "upi",
}


def rule_analysis(url: str) -> dict:
    """Run transparent rule checks on a URL.

    Returns dict: score (0-100), reasons, findings (list of short rule ids),
    keywords (list), brand_matches (list).
    """
    info = parse_url(url)
    host = info["host"]
    path = info["path"]
    candidate = info["candidate"]
    scheme = info["scheme"]
    main_domain = registrable_domain(host)

    score = 0
    reasons: list[str] = []
    findings: list[str] = []

    def add(points: int, reason: str, finding: str) -> None:
        nonlocal score
        score += points
        reasons.append(reason)
        findings.append(finding)

    if not host:
        return {"score": 0, "reasons": [], "findings": [], "keywords": [], "brand_matches": []}

    lowered = candidate.lower()
    tokens = set(re.split(r"[^a-z0-9]+", lowered))
    compact = re.sub(r"[^a-z0-9]+", "", lowered)
    matched_keywords = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in tokens or kw in compact or ("-" in kw and kw in lowered):
            matched_keywords.append(kw)

    brand_matches = find_brand_impersonation(host, path)

    if scheme != "https":
        add(10, "The link does not use HTTPS, so the connection is not encrypted.", "no_https")
    else:
        # HTTPS alone is NOT proof of safety; intentionally adds zero points.
        reasons.append("The link uses HTTPS, but HTTPS alone does not prove a website is safe.")

    if is_ip_address(host):
        add(30, "The web address uses a raw IP address instead of a normal website name. This is common in phishing links.", "ip_address")

    if main_domain in SHORTENER_DOMAINS:
        add(30, "This is a shortened link. It hides the real destination website until you click it.", "shortened")

    if len(candidate) > 100:
        add(15, f"The URL is unusually long ({len(candidate)} characters), which can hide the real website.", "very_long_url")
    elif len(candidate) > 75:
        add(10, f"The URL is long ({len(candidate)} characters), which can hide the real website.", "long_url")

    rest_after_scheme = candidate.split("://", 1)[-1]
    if "@" in rest_after_scheme.split("/", 1)[0]:
        add(15, "The link contains an '@' symbol in the address, which can disguise the real website.", "at_symbol")

    if "xn--" in host:
        add(15, "The domain uses Punycode (characters starting with 'xn--'), which can imitate real brand names.", "punycode")

    if info["port"] is not None and info["port"] not in (80, 443):
        add(6, f"The link uses an unusual network port ({info['port']}).", "nonstandard_port")

    if "//" in path:
        add(6, "The URL path contains '//', which is unusual for normal websites.", "double_slash_path")

    labels = [label for label in host.split(".") if label]
    subdomain_count = max(len(labels) - 2, 0)
    if ".".join(labels[-2:]) in ("co.in", "org.in", "net.in", "gov.in", "ac.in", "com.au", "co.uk"):
        subdomain_count = max(len(labels) - 3, 0)
    if subdomain_count >= 3:
        add(10, "The link has many subdomains, which is often used to make a fake website look official.", "many_subdomains")

    if "-" in host:
        hyphen_count = host.count("-")
        if hyphen_count >= 2:
            add(10, "The website name contains multiple hyphens, a common pattern in fake bank and brand websites.", "multiple_hyphens")
        else:
            add(6, "The website name contains a hyphen, a common pattern in fake bank and brand websites.", "hyphen_in_domain")

    domain_digits = sum(ch.isdigit() for ch in host)
    if domain_digits >= 3:
        add(8, "The website name contains many digits, which is unusual for genuine company domains.", "digits_in_domain")

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        add(12, f"The website ends with '.{tld}', a low-cost domain extension commonly used by scam websites.", "suspicious_tld")

    if len(candidate) > 0 and any(ch in host for ch in ("_",)):
        add(6, "The website name contains unusual characters.", "underscore_in_domain")

    if matched_keywords:
        kw_points = min(len(matched_keywords) * 5, 20)
        add(kw_points, "The link contains suspicious words commonly used in phishing: " + ", ".join(matched_keywords[:6]) + ".", "suspicious_keywords")

    if brand_matches:
        brand, official = brand_matches[0]
        add(25, f"The link appears to use the name '{brand}' but is not hosted on its official website ({official}). This is a common brand-impersonation / phishing pattern.", "brand_impersonation")
        action_hits = [kw for kw in matched_keywords if kw in BRAND_ACTION_WORDS]
        if action_hits:
            add(12, "A real brand name is combined with action words like '" + "', '".join(action_hits[:3]) + "', which is a classic phishing pattern.", "brand_and_action_words")

    return {
        "score": min(100, score),
        "reasons": reasons,
        "findings": findings,
        "keywords": matched_keywords,
        "brand_matches": brand_matches,
    }


def analyze_link(url: str) -> dict:
    """Analyse a URL and return the standard ScamShield result dictionary."""
    rules = rule_analysis(url)
    rule_score = rules["score"]

    reasons = list(rules["reasons"])
    recommendations: list[str] = []
    detection_method = ["Rule-based URL analysis", "URL feature extraction"]

    if rules["keywords"]:
        recommendations.append(
            "Do not enter your bank details, UPI PIN, OTP or passwords on a link that asks you to 'verify', 'update' or 'login'."
        )
    if "shortened" in rules["findings"]:
        recommendations.append(
            "Expand shortened links using a link preview tool before opening them, and never enter personal details after opening one."
        )
    if "no_https" in rules["findings"]:
        recommendations.append("Avoid entering any personal or payment information on a page without HTTPS.")
    if rules["brand_matches"]:
        recommendations.append(
            "Open your bank or payment app directly, or type the official website address yourself instead of using links from messages."
        )

    ml_probability = None
    ml_note = None
    artifact = load_model_artifact(MODEL_FILENAME)
    if artifact and "model" in artifact:
        features = extract_url_features(url)
        ml_probability = positive_class_probability(artifact["model"], [features])
        if ml_probability is not None:
            trained_on = artifact.get("trained_on_label") or artifact.get("trained_on") or "trained model"
            detection_method.append(f"Random Forest classifier ({trained_on})")
            ml_note = (
                "The Random Forest score is a model estimate based on similar training URLs. "
                "It is not a verified probability that this website is fraudulent."
            )
    else:
        detection_method.append("Random Forest model not found (run train.py to train it)")

    final_score = combine_rule_and_ml(rule_score, ml_probability)

    if not reasons:
        reasons.append("No obvious suspicious pattern was found in the URL structure.")
    if final_score < 30:
        recommendations.append(
            "Still check the website address carefully before logging in or paying. A low score does not guarantee that a website is genuine."
        )

    extra = {
        "details": {
            "host": parse_url(url)["host"],
            "registrable_domain": registrable_domain(parse_url(url)["host"]),
            "https": parse_url(url)["scheme"] == "https",
            "rule_score": rule_score,
            "ml_probability_percent": round(ml_probability * 100, 1) if ml_probability is not None else None,
            "matched_keywords": rules["keywords"],
            "ml_note": ml_note,
        }
    }
    return build_result(final_score, reasons, recommendations, detection_method, extra=extra)
