"""
MODULE 4 - JOB OFFER CHECKER

Detects potentially fraudulent job and internship offers using transparent
rule-based analysis of the description, company name, email and payment
requirements.

Important fairness rule:
  - A free email provider (Gmail, Yahoo, etc.) is treated only as a MINOR
    warning, never as proof of fraud. Most genuine small companies also use
    free email addresses.
"""
from __future__ import annotations

import re

from app.scoring import build_result

FREE_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "rediffmail.com", "aol.com",
    "icloud.com", "protonmail.com", "proton.me", "mail.com", "zohomail.com",
}

SUSPICIOUS_COMPANY_WORDS = (
    "registration", "verify", "verification", "online form", "career portal",
    "job portal", "hiring portal", "placement",
)

FAKE_JOB_PATTERNS = [
    {
        "id": "advance_payment",
        "weight": 35,
        "patterns": [
            r"\b(registration|joining|training|laptop|security|processing|verification|application)\s*(fee|fees|charge|charges|deposit|amount)\b",
            r"\brefundable (security|registration|deposit)\b",
            r"\bpay\b.{0,25}(₹|rs\.?|inr)\s*\d+",
            r"\b(security|advance) deposit\b",
        ],
        "explanation": "It asks for a registration fee, security deposit or other advance payment. Genuine employers never ask candidates to pay money to get a job.",
        "recommendation": "Never pay any registration, training, security or laptop fee for a job offer. Real employers pay you, not the other way round.",
    },
    {
        "id": "no_interview",
        "weight": 22,
        "patterns": [
            r"\bno\s+interview\b",
            r"\bwithout\s+(any\s+)?interview\b",
            r"\bno\s+(face[- ]to[- ]face\s+)?(interview|written test|test)\s+(is\s+)?(required|needed)\b",
            r"\b(selected|hired|shortlisted)\s+(directly|without\s+(any\s+)?interview)\b",
            r"\bdirect\s+joining\b",
            r"\binterview\s+not\s+(required|needed)\b",
        ],
        "explanation": "It promises selection or joining without any interview. Genuine companies always screen candidates before hiring.",
        "recommendation": "Be careful of offers that skip the interview process. Verify the company and ask for a proper interview and written offer letter.",
    },
    {
        "id": "urgent_pressure",
        "weight": 12,
        "patterns": [
            r"\b(immediate|urgent)\s+(joining|requirement|recruitment)\b",
            r"\bjoin\s+(today|immediately|now)\b",
            r"\bwithin\s+\d+\s*(hours?|hrs?|minutes?)\b",
            r"\blimited\s+(seats|slots|vacancies)\b",
            r"\bonly\s+\d+\s+(seats|slots|vacancies)\b",
            r"\bapply\s+(fast|immediately|within)\b",
        ],
        "explanation": "It creates urgency or pressure to join quickly. Scammers use time pressure so you pay before checking the offer.",
        "recommendation": "Take your time. Verify the company independently before paying or sharing any documents.",
    },
    {
        "id": "personal_documents",
        "weight": 20,
        "patterns": [
            r"\b(aadhaar|aadhar|pan card|pan number|bank account|bank details|passbook|net ?banking|upi id|upi pin|otp)\b",
            r"\b(share|send|upload|provide)\b.{0,30}\b(aadhaar|aadhar|pan|bank details|passbook|otp)\b",
        ],
        "explanation": "It asks for sensitive documents or details like Aadhaar, PAN, bank account or OTP. Such details can be misused for loans or fraud.",
        "recommendation": "Never share Aadhaar, PAN, bank details or OTP before you have verified the employer and received a written offer letter. Never share an OTP at all.",
    },
    {
        "id": "unrealistic_salary",
        "weight": 18,
        "patterns": [
            r"\bearn\b.{0,30}(₹|rs\.?|inr)?\s*(\d{1,3}(,\d{2,3})+|\d{4,})\s*(/-)?\s*(per\s+day|daily|per\s+week|weekly)\b",
            r"\b(\d{1,3}(,\d{2,3})+|\d{4,})\s*(/-)?\s*(rupees)?\s*(per\s+day|daily)\b",
            r"\b(earn|income|salary)\b.{0,25}\b(\d{2,3})\s*(k|lakh|lakhs)\b.{0,15}\b(per\s+month|monthly)\b.{0,40}\b(data entry|typing|part[- ]time|simple work|copy paste)\b",
            r"\bno (experience|qualification|skills?) (is )?(required|needed)\b.{0,80}\b(earn|salary|income)\b",
            r"\b(quick|easy|fast)\s+money\b",
            r"\bwork from home\b.{0,60}\b(earn|income|salary)\b.{0,30}(\d{2,3},?\d{3,}|\d{2,3}\s*k)\b",
        ],
        "explanation": "It promises unusually high or easy earnings for simple work. Scammers attract victims with unrealistic salary offers.",
        "recommendation": "Compare the salary with normal market rates for that role. Be suspicious of very high pay for simple work with no experience.",
    },
    {
        "id": "fake_government_job",
        "weight": 15,
        "patterns": [
            r"\b(government|govt\.?|sarkari)\s+(job|vacancy|post|recruitment)\b.{0,80}\b(fee|deposit|registration|pay|whatsapp|telegram|link)\b",
            r"\bdirect\s+(government|govt\.?)\s+(job|joining)\b",
            r"\bgovernment job guarantee\b",
        ],
        "explanation": "It claims to offer a government job with fees or direct joining. Government recruitment is done only through official notifications and exams.",
        "recommendation": "Check government vacancies only on official department websites or employment news. Never pay anyone for a guaranteed government job.",
    },
    {
        "id": "messaging_app_contact",
        "weight": 10,
        "patterns": [
            r"\b(whatsapp|telegram)\b.{0,25}\b(\+?\d[\d\s-]{8,}|number|group|contact)\b",
            r"\b(contact|message|dm|ping)\b.{0,25}\b(whatsapp|telegram)\b",
        ],
        "explanation": "It asks you to continue the hiring process on WhatsApp or Telegram. Fraudulent recruiters prefer these channels because they are hard to trace.",
        "recommendation": "Prefer offers that use an official company email and formal interview process. Be careful with interviews done only on WhatsApp/Telegram.",
    },
    {
        "id": "fake_agency",
        "weight": 12,
        "patterns": [
            r"\b(registered company|iso certified|mnc)\b.{0,60}\b(registration fee|security deposit|pay)\b",
            r"\b(placement|job) guarantee\b",
            r"\b100% (job )?guarantee\b",
        ],
        "explanation": "It advertises guarantees or certifications together with payment requests — a common pattern in fake recruitment agencies.",
        "recommendation": "Verify the recruitment agency's registration and reputation before paying or sharing documents.",
    },
]


def _salary_warning(salary_text: str) -> tuple[int, str] | None:
    """Return (points, reason) if the entered salary is unrealistically high."""
    if not salary_text:
        return None
    original = salary_text.strip()
    cleaned = original.lower().replace(",", "")
    numbers = [float(n) for n in re.findall(r"\d+(?:\.\d+)?", cleaned)]
    if not numbers:
        return None
    amount = max(numbers)
    if "lpa" in cleaned or "lakh" in cleaned or "lac" in cleaned:
        amount *= 100000
    elif re.search(r"\d\s*k\b", cleaned):
        amount *= 1000
    is_annual = any(word in cleaned for word in ("per annum", "p.a", "lpa", "annual", "yearly", "per year", "year"))
    monthly = amount / 12.0 if is_annual else amount

    if "intern" in cleaned:
        monthly_ceiling = 60000
    elif any(word in cleaned for word in ("fresher", "entry", "data entry", "typing")):
        monthly_ceiling = 80000
    else:
        monthly_ceiling = 250000
    if monthly > monthly_ceiling:
        return (
            15,
            f"The offered salary ({original[:40]}) looks unrealistically high for this role.",
        )
    return None


def analyze_job_offer(
    description: str,
    company_name: str = "",
    recruiter_email: str = "",
    salary_offered: str = "",
    payment_requested: bool = False,
    interview_conducted: str = "not_sure",
    documents_requested: bool = False,
) -> dict:
    """Analyse a job offer and return the standard ScamShield result dictionary."""
    text = description or ""
    lowered = text.lower()
    score = 0
    reasons: list[str] = []
    recommendations: list[str] = []
    findings: list[str] = []

    for rule in FAKE_JOB_PATTERNS:
        if any(re.search(pattern, lowered, re.IGNORECASE) for pattern in rule["patterns"]):
            score += rule["weight"]
            reasons.append(rule["explanation"])
            recommendations.append(rule["recommendation"])
            findings.append(rule["id"])

    if payment_requested:
        score += 35
        if "advance_payment" not in findings:
            reasons.append("The offer mentions a payment request (registration fee, security deposit or training fee). Genuine employers never ask candidates to pay money for a job.")
            recommendations.append("Do not pay any fee for a job offer. Real employers pay you, not the other way round.")
            findings.append("advance_payment")

    if interview_conducted == "no":
        if "no_interview" not in findings:
            score += 22
            reasons.append("The offer states that no interview was conducted. Genuine companies always screen candidates before hiring.")
            recommendations.append("Ask for a proper interview and written offer letter before sharing any documents or paying anything.")
            findings.append("no_interview")

    if documents_requested:
        if "personal_documents" not in findings:
            score += 20
            reasons.append("The offer asks for sensitive documents like Aadhaar, PAN or bank details at this stage. These can be misused for loans or fraud.")
            recommendations.append("Do not share Aadhaar, PAN or bank details until you have verified the employer and received a written offer letter.")
            findings.append("personal_documents")

    salary_check = _salary_warning(salary_offered or "")
    if salary_check:
        points, reason = salary_check
        score += points
        reasons.append(reason)
        recommendations.append("Compare the offered salary with normal market rates for this role and experience level.")
        findings.append("high_salary")

    email = (recruiter_email or "").strip().lower()
    email_domain = email.split("@")[-1] if "@" in email else ""
    if email_domain in FREE_EMAIL_DOMAINS:
        score += 8
        reasons.append(
            f"The recruiter uses a free email service ({email_domain}). This is not proof of fraud — many small genuine companies also use free email — but big companies usually contact you from their own domain."
        )
        recommendations.append(
            "Verify the recruiter through the company's official website or phone number before sharing documents or money."
        )
        findings.append("free_email")
    elif email and email_domain and not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", email_domain):
        score += 8
        reasons.append("The recruiter's email address does not look like a normal company email address.")
        findings.append("odd_email")

    company = (company_name or "").strip()
    if not company:
        score += 5
        reasons.append("No company name was provided, so the employer could not be verified.")
        recommendations.append("Ask for the full legal company name and verify it on official company registries or the company's website.")
        findings.append("missing_company")
    else:
        if len(company) < 3:
            score += 5
            reasons.append("The company name is very short and could not be verified.")
            findings.append("short_company")
        if any(word in company.lower() for word in SUSPICIOUS_COMPANY_WORDS) and any(
            word in lowered for word in ("fee", "deposit", "pay", "registration")
        ):
            score += 10
            reasons.append("The company name looks like a generic 'portal' or 'placement' name combined with payment requests.")
            findings.append("generic_company")

    if score >= 45:
        recommendations.append(
            "If you already paid money or shared documents, contact your bank immediately and report at cybercrime.gov.in or call 1930."
        )
    if not reasons:
        reasons.append("No common fake job offer warning signs were found in the provided details.")
        recommendations.append(
            "Still verify the company independently and never pay money for a job offer."
        )

    detection_method = [
        "Rule-based job offer analysis",
        "Text pattern matching and form-field checks",
    ]
    extra = {
        "details": {
            "company_name": company or "Not provided",
            "recruiter_email_domain": email_domain or "Not provided",
            "findings": findings,
            "note": "Rule-based check only. A low score does not guarantee that an offer is genuine.",
        }
    }
    return build_result(min(100, score), reasons, recommendations, detection_method, extra=extra)
