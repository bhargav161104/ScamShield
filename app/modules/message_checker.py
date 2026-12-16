"""
MODULE 2 - MESSAGE CHECKER

Analyses SMS / WhatsApp messages using:
  1. Rule-based keyword and pattern analysis (clear explanations)
  2. TF-IDF + Logistic Regression model trained by train.py (if available)

PRIVACY:
  - The message is processed in memory only.
  - It is NEVER written to the database and NEVER logged.
  - Only the final risk level, score and timestamp are stored by the route.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.modules.link_checker import rule_analysis as link_rule_analysis
from app.scoring import build_result, combine_rule_and_ml
from utils.ml_utils import load_model_artifact, positive_class_probability

MODEL_FILENAME = "message_model.joblib"

# Each category has fixed vocabulary patterns, a fixed points weight and a
# plain-language explanation for ordinary users.
CATEGORY_RULES = [
    {
        "name": "Fake KYC / Aadhaar update scam",
        "weight": 32,
        "patterns": [
            r"\bkyc\b",
            r"\bre-?kyc\b",
            r"\bekyc\b",
            r"know your customer",
            r"\baadhaar\b.{0,40}\b(update|link|verify|verification|suspend|block|expire|expiry)\b",
            r"\bpan card\b.{0,40}\b(update|link|verify|expire|block)\b",
        ],
        "explanation": "It mentions KYC / Aadhaar / PAN updates. Banks and UIDAI never ask you to update KYC through a link or message.",
        "recommendation": "Never update KYC, Aadhaar or PAN through links in SMS/WhatsApp. Use your bank's official app or visit a branch.",
    },
    {
        "name": "Digital arrest / fake police scam",
        "weight": 60,
        "patterns": [
            r"\bdigital arrest\b",
            r"\b(cbi|narcotics|customs department|enforcement directorate|cyber ?cell|crime branch|police station|supreme court|high court)\b",
            r"\bmoney laundering\b",
            r"\b(arrest|detention) warrant\b",
            r"\b(fir|case)\b.{0,30}\b(registered|filed|lodged)\b",
            r"\billegal (activity|activities|transaction|parcel|item|items|goods)\b",
        ],
        "explanation": "It uses police / CBI / court threats (a 'digital arrest' or money-laundering case). Indian police never investigate over a video call or demand money to avoid arrest.",
        "recommendation": "Do not stay on the call or send any money. Disconnect and report it to 1930 or cybercrime.gov.in, and verify with your local police station.",
    },
    {
        "name": "OTP theft attempt",
        "weight": 46,
        "patterns": [
            r"\b(share|send|tell|forward|provide|type|enter)\b.{0,35}\b(otp|one[- ]time password|verification code|code)\b",
            r"\b(otp|verification code)\b.{0,25}\b(share|forward|tell|send)\b",
            r"\b(otp|code)\b.{0,20}\bwith (me|us|our)\b",
        ],
        "check_negation": True,
        "explanation": "It asks you to share or forward an OTP / verification code. No bank, company or government official will ever ask for your OTP.",
        "recommendation": "Never share an OTP with anyone, even if the caller claims to be from your bank, the government or customer care.",
    },
    {
        "name": "Bank account blocking threat",
        "weight": 28,
        "patterns": [
            r"\baccount\b.{0,40}\b(blocked|block|suspended|suspend|deactivated|deactivate|freeze|frozen|closed|close)\b",
            r"\b(blocked|suspended|deactivated|frozen)\b.{0,25}\baccount\b",
            r"\baccount\b.{0,25}\bwill be\b.{0,25}\b(blocked|closed|suspended|deactivated|frozen)\b",
        ],
        "explanation": "It threatens that your bank account will be blocked or suspended. Banks do not block accounts through SMS/WhatsApp threats.",
        "recommendation": "Contact your bank only through the number printed on your card/passbook or through the official app.",
    },
    {
        "name": "Fake parcel / delivery scam",
        "weight": 28,
        "patterns": [
            r"\b(parcel|courier|shipment|package|consignment)\b.{0,50}\b(failed|held|customs|pending|stuck|blocked|fee|duty|charge|pay|redeliver|reschedule)\b",
            r"\b(failed|held|customs|pending|stuck|blocked|fee|duty|charge|redeliver|reschedule)\b.{0,40}\b(parcel|courier|shipment|package|consignment)\b",
            r"\bindia post\b.{0,60}\b(pay|fee|duty|held|failed|delivery fee)\b",
            r"\b(customs duty|delivery fee|redelivery charge|reschedule delivery)\b",
        ],
        "explanation": "It talks about a parcel or courier delivery problem. Scammers send fake delivery-fee messages with payment links.",
        "recommendation": "Track your parcel only on the official courier website or app. Do not pay through links or phone numbers given in such messages.",
    },
    {
        "name": "Fake lottery / prize scam",
        "weight": 32,
        "patterns": [
            r"\b(lottery|lottery?e|lotto|jackpot|bumper)\b",
            r"\b(you have won|you won|congratulations.{0,30}won)\b",
            r"\bprize\b.{0,30}\b(claim|crore|lakh|rs|₹|win|winner|cash)\b",
            r"\blucky (winner|draw)\b",
            r"\b(claim|collect)\b.{0,25}\b(prize|reward|gift|cash prize)\b",
        ],
        "explanation": "It claims you have won a lottery, prize or reward that you never entered.",
        "recommendation": "Do not pay any 'fee' or share bank details to claim a prize. Genuine lotteries do not ask winners for advance payments.",
    },
    {
        "name": "Task-based earning scam",
        "weight": 32,
        "patterns": [
            r"\b(part[- ]time|work from home|online)\b.{0,30}\b(job|work|earning|earn|task)\b",
            r"\b(daily|per)\s*(task|earning|income)\b",
            r"\bearn\b.{0,20}(₹|rs\.?|inr)?\s*\d+",
            r"\b(task|rating|review|like)\b.{0,25}\b(commission|earning|paid|payment|telegram)\b",
            r"\btelegram\b",
            r"\bprepaid task\b",
            r"\bhotel review\b|\brating task\b|\blike and subscribe\b",
        ],
        "explanation": "It offers easy task-based or part-time online earning (often through Telegram groups). This is a common 'task scam' pattern.",
        "recommendation": "Do not pay any deposit or 'prepaid task' amount. Real employers do not pay per like or ask you to join Telegram groups for work.",
    },
    {
        "name": "Investment fraud",
        "weight": 32,
        "patterns": [
            r"\b(invest|investment|trading|stock market|share market|intraday|forex|crypto|bitcoin)\b.{0,40}\b(guaranteed?|assured|double|triple|profit|return|tips|group|expert|mentor)\b",
            r"\b(guaranteed?|assured|fixed)\b.{0,20}\b(return|profit|income)s?\b",
            r"\bdouble your money\b",
            r"\b\d{2,3}\s*%\s*(return|profit)s?\b",
            r"\b(sip|ipo|demat)\b.{0,30}\b(guaranteed|assured|risk[- ]free)\b",
            r"\b(trading|investment)\s+(group|tips|advisor|mentor)\b",
        ],
        "explanation": "It promises high, guaranteed or quick investment returns. Such promises are a hallmark of investment fraud.",
        "recommendation": "Check SEBI registration before investing and never transfer money to personal accounts or unknown trading apps.",
    },
    {
        "name": "Fake customer care scam",
        "weight": 30,
        "patterns": [
            r"\b(customer care|customer support|helpline number|toll[- ]free number|support number)\b",
            r"\bcall (this|the|on)\b.{0,20}\b(number|no\.?|helpline|executive)\b",
            r"\b(anydesk|teamviewer|quick support|rustdesk|airdroid)\b",
            r"\bscreen shar(e|ing)\b|\bremote access\b",
            r"\b(google pay|phonepe|paytm|amazon|flipkart)\b.{0,25}\b(customer care|helpline|support number)\b",
        ],
        "explanation": "It asks you to contact a customer care / helpline number or install a remote-access app. Fake customer care numbers are widely spread on search engines and social media.",
        "recommendation": "Find customer care numbers only from the official app or website. Never install remote-access apps like AnyDesk or TeamViewer for 'support'.",
    },
    {
        "name": "Suspicious payment request",
        "weight": 25,
        "patterns": [
            r"\b(pay|send|transfer)\b.{0,20}(₹|rs\.?|inr)\s*\d+",
            r"\bpay\b.{0,20}\b(registration|deposit|fee|fees|joining|training|security)\b",
            r"\b(pay|send|transfer)\b.{0,20}\b(money|amount|cash)\b",
            r"\b(registration fee|security deposit|processing fee|advance payment|joining fee|delivery fee|refundable deposit)\b",
            r"\bscan (this |the )?qr\b",
            r"\bupi (id|pin)\b.{0,30}\b(send|share|pay|transfer|enter)\b",
            r"\b(google pay|phonepe|paytm)\b.{0,20}\b(number|id)\b",
            r"\bpay now\b",
            r"\bpayment link\b",
        ],
        "explanation": "It asks you to pay or transfer money (fees, deposits or QR/UPI payments). Scammers create urgency around such payments.",
        "recommendation": "Never pay registration fees, deposits or 'penalties' demanded through messages or calls. Verify the request independently.",
    },
]

URGENCY_PATTERNS = [
    r"\burgent(ly)?\b",
    r"\bimmediately\b",
    r"\bwithin\s+\d+\s*(minutes?|hours?|hrs?)\b",
    r"\b(today|tonight) (itself|only)\b",
    r"\blast (chance|warning|date)\b",
    r"\bact now\b",
    r"\bfinal (warning|notice)\b",
    r"\blimited (time|hours?|slots?)\b",
]

SECRECY_PATTERNS = [
    r"\bdo not (tell|inform|disclose|share (this|it) with)\b",
    r"\bdon'?t tell anyone\b",
    r"\bstay on (the )?(video )?call\b",
    r"\bnot (to )?disconnect\b",
    r"\bkeep (this|it) secret\b",
    r"\bconfidential (case|matter|investigation)\b",
]

NEGATION_WORDS = ("not ", "never ", "don't ", "dont ", "do not ", "no one ", "nobody ")

URL_PATTERN = re.compile(r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+)", re.IGNORECASE)

_COMPILED_CATEGORIES = [
    {
        **rule,
        "compiled": [re.compile(pattern, re.IGNORECASE) for pattern in rule["patterns"]],
    }
    for rule in CATEGORY_RULES
]
_URGENCY_COMPILED = [re.compile(p, re.IGNORECASE) for p in URGENCY_PATTERNS]
_SECRECY_COMPILED = [re.compile(p, re.IGNORECASE) for p in SECRECY_PATTERNS]
_NEGATION_RE = re.compile(r"(?:" + "|".join(re.escape(w.strip()) for w in NEGATION_WORDS) + r")\s*$", re.IGNORECASE)
# Inside a matched phrase, a negation right before the action verb means it is
# a warning (e.g. "Do not share this OTP"), not a request.
_NEGATED_ACTION_RE = re.compile(
    r"\b(?:not|never|don'?t|dont|no one|nobody)\s+(?:to\s+)?(?:share|forward|tell|send|provide|give|disclose)\b",
    re.IGNORECASE,
)


def _match_without_negation(text: str, pattern: re.Pattern) -> bool:
    """Return True if pattern matches somewhere NOT preceded by a negation word."""
    for match in pattern.finditer(text):
        prefix = text[max(0, match.start() - 25):match.start()]
        if _NEGATION_RE.search(prefix):
            continue
        if _NEGATED_ACTION_RE.search(match.group(0)):
            continue
        return True
    return False


def _extract_urls(text: str) -> list[str]:
    urls = []
    for match in URL_PATTERN.finditer(text):
        raw = match.group(0).rstrip(".,;:)!?\"'")
        if raw:
            urls.append(raw)
    return urls


def rule_analysis(text: str) -> dict:
    """Run rule-based message analysis. Returns score, reasons, matched categories."""
    score = 0
    reasons: list[str] = []
    recommendations: list[str] = []
    matched_categories: list[str] = []
    matched_patterns: list[str] = []

    for category in _COMPILED_CATEGORIES:
        matched = False
        if category.get("check_negation"):
            for pattern in category["compiled"]:
                if _match_without_negation(text, pattern):
                    matched = True
                    matched_patterns.append(pattern.pattern)
                    break
        else:
            for pattern in category["compiled"]:
                if pattern.search(text):
                    matched = True
                    matched_patterns.append(pattern.pattern)
                    break
        if matched:
            matched_categories.append(category["name"])
            score += category["weight"]
            reasons.append(category["explanation"])
            recommendations.append(category["recommendation"])

    if "Task-based earning scam" in matched_categories and "Suspicious payment request" in matched_categories:
        score += 15
        reasons.append("It combines an easy online task job with a payment request. Asking for a registration fee or deposit to start task work is a clear sign of a task scam.")
        matched_patterns.append("task_plus_payment")

    if any(p.search(text) for p in _URGENCY_COMPILED):
        score += 8
        reasons.append("It uses urgency words (like 'urgent', 'immediately' or 'within 24 hours') to pressure you into acting fast without thinking.")
        matched_patterns.append("urgency")

    if any(p.search(text) for p in _SECRECY_COMPILED):
        score += 12
        reasons.append("It asks you to stay on a call or keep things secret from others — a common pressure tactic in digital arrest scams.")
        matched_patterns.append("secrecy_or_pressure")

    suspicious_link_hosts: list[str] = []
    for url in _extract_urls(text):
        link_info = link_rule_analysis(url)
        if link_info["score"] >= 30:
            try:
                host = urlsplit(url if "://" in url else "http://" + url).hostname or url
            except ValueError:
                host = url
            if host not in suspicious_link_hosts:
                suspicious_link_hosts.append(host)
    if suspicious_link_hosts:
        score += 12
        reasons.append(
            "The message contains a link with suspicious features (" + ", ".join(suspicious_link_hosts[:3]) + ")."
        )
        recommendations.append("Do not open unknown links in SMS or WhatsApp messages.")
        matched_patterns.append("suspicious_link")

    return {
        "score": min(100, score),
        "reasons": reasons,
        "recommendations": recommendations,
        "categories": matched_categories,
        "matched_patterns": matched_patterns,
        "link_hosts": suspicious_link_hosts,
    }


def analyze_message(text: str) -> dict:
    """Analyse a message and return the standard ScamShield result dictionary."""
    rules = rule_analysis(text)
    rule_score = rules["score"]

    reasons = list(rules["reasons"])
    recommendations = list(rules["recommendations"])
    detection_method = ["Rule-based scam keyword analysis", "Text pattern matching"]

    ml_probability = None
    ml_note = None
    artifact = load_model_artifact(MODEL_FILENAME)
    if artifact and "pipeline" in artifact:
        ml_probability = positive_class_probability(artifact["pipeline"], [text])
        if ml_probability is not None:
            trained_on = artifact.get("trained_on_label") or artifact.get("trained_on") or "trained model"
            detection_method.append(f"TF-IDF + Logistic Regression ({trained_on})")
            ml_note = (
                "The machine-learning score is a model estimate based on similar training messages. "
                "It is not a verified probability that this message is a scam."
            )
    else:
        detection_method.append("Machine-learning model not found (run train.py to train it)")

    final_score = combine_rule_and_ml(rule_score, ml_probability)

    if not reasons:
        reasons.append("No common scam keywords or pressure patterns were found in this message.")
    if final_score < 30:
        recommendations.append(
            "This message does not show clear scam signs, but still never share OTPs, passwords or money with unknown senders."
        )

    extra = {
        "details": {
            "rule_score": rule_score,
            "matched_categories": rules["categories"],
            "ml_probability_percent": round(ml_probability * 100, 1) if ml_probability is not None else None,
            "suspicious_link_hosts": rules["link_hosts"],
            "ml_note": ml_note,
        }
    }
    return build_result(final_score, reasons, recommendations, detection_method, extra=extra)
