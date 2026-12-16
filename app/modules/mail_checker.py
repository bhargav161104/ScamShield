"""
MODULE 6 - MAIL CHECKER

Analyses a pasted email (header lines + body) for common phishing and scam
patterns using transparent rules:

  - Sender header checks: brand / display-name impersonation, look-alike
    domains, suspicious TLDs, free email providers, Reply-To mismatch.
  - Subject & body checks: reuses the Message Checker scam categories
    (fake KYC, digital arrest, OTP theft, lottery, task, payment ...),
    credential requests and dangerous attachment mentions.
  - Embedded links are checked with the Link Checker's rule analysis.

Privacy: the email text is analysed in memory only. It is NEVER stored,
logged, or echoed back. Nothing is fetched or visited over the network.
"""
from __future__ import annotations

import re

from app.modules.message_checker import rule_analysis as message_rule_analysis
from app.scoring import build_result
from utils.features import (
    BRAND_OFFICIAL_DOMAINS,
    SUSPICIOUS_TLDS,
    find_brand_impersonation,
    registrable_domain,
)

FREE_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "rediffmail.com", "aol.com",
    "icloud.com", "protonmail.com", "proton.me", "mail.com", "zohomail.com",
}

KNOWN_HEADERS = {
    "from", "reply-to", "replyto", "sender", "return-path", "to", "cc", "bcc",
    "subject", "date", "received", "authentication-results", "message-id",
    "mime-version", "content-type", "content-transfer-encoding", "x-mailer",
    "dkim-signature", "received-spf",
}

AUTHORITY_PHRASES = (
    "customer care",
    "income tax department",
    "reserve bank of india",
    "cyber cell",
    "cyber crime branch",
    "government of india",
    "govt of india",
    "passport office",
    "traffic challan",
)

DANGEROUS_ATTACHMENT_EXTENSIONS = (
    "exe", "scr", "bat", "cmd", "pif", "js", "jse", "vbs", "vbe", "wsf", "jar",
    "apk", "msi", "reg", "ps1", "hta", "iso", "img", "zip", "rar", "7z",
    "docm", "xlsm", "pptm",
)

EMAIL_ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_HEADER_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9-]{0,30})\s*:\s*(.*)$")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")

_ATTACHMENT_RE = re.compile(
    r"\b[\w-]+\.(" + "|".join(DANGEROUS_ATTACHMENT_EXTENSIONS) + r")\b",
    re.IGNORECASE,
)
_MACRO_RE = re.compile(
    r"\b(enable|turn on|allow)\s+(macros?|editing|content)\b|\bpassword[- ]protected\s+(zip|archive|attachment)\b",
    re.IGNORECASE,
)
_CREDENTIAL_PATTERNS = [
    re.compile(
        r"\b(enter|send|share|provide|confirm|verify|update|submit|reply with)\b.{0,35}"
        r"\b(password|passcode|pin|cvv|card number|debit card|credit card|"
        r"net ?banking (id|password|credentials)|internet banking|aadhaar number|pan number)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(password|passcode|pin|cvv|card number)\b.{0,30}"
        r"\b(expire|expires|expired|blocked|suspended|verify|confirm|update)\b",
        re.IGNORECASE,
    ),
]
_NEGATED_ACTION_RE = re.compile(
    r"\b(?:not|never|don'?t|dont|no one|nobody)\s+(?:to\s+)?(?:share|forward|tell|send|provide|give|disclose|enter)\b",
    re.IGNORECASE,
)
_NEGATION_PREFIX_RE = re.compile(r"\b(?:not|never|don'?t|dont|no one|nobody)\s*$", re.IGNORECASE)

_ALL_OFFICIAL_DOMAINS = set().union(*BRAND_OFFICIAL_DOMAINS.values())


def _split_address(raw: str) -> tuple[str, str]:
    """Return (display_name, email_address) from a 'Name <addr>' style value."""
    value = (raw or "").strip()
    if not value:
        return "", ""
    match = re.match(r"^\s*(.*?)\s*<\s*([^>]+)\s*>\s*$", value)
    if match:
        name = match.group(1).strip().strip('"').strip("'")
        found = EMAIL_ADDRESS_RE.search(match.group(2))
        return name, (found.group(0).lower() if found else "")
    found = EMAIL_ADDRESS_RE.search(value)
    if found:
        name = value[:found.start()].strip().strip('"').strip("'").strip(",;<>").strip()
        return name, found.group(0).lower()
    return value.strip('"').strip("'"), ""


def parse_email(email_text: str) -> dict:
    """Split a pasted email into header fields and body (no network access)."""
    text = (email_text or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    headers: dict[str, str] = {}
    last_key = None
    index = 0
    body_start = None

    while index < len(lines):
        line = lines[index]
        if not line.strip():
            body_start = index + 1
            break
        if line[:1] in (" ", "\t") and last_key:
            headers[last_key] = (headers[last_key] + " " + line.strip()).strip()
            index += 1
            continue
        match = _HEADER_LINE_RE.match(line)
        if match and match.group(1).lower() in KNOWN_HEADERS:
            last_key = match.group(1).lower()
            if last_key not in headers:
                headers[last_key] = match.group(2).strip()
            index += 1
            continue
        break

    if body_start is not None:
        body = "\n".join(lines[body_start:]).strip()
    elif headers:
        body = "\n".join(lines[index:]).strip()
    else:
        body = text.strip()

    from_display_name, from_email = _split_address(headers.get("from", ""))
    reply_raw = headers.get("reply-to") or headers.get("replyto") or ""
    reply_name, reply_email = _split_address(reply_raw)

    return {
        "has_headers": bool(headers),
        "headers": headers,
        "from_display_name": from_display_name,
        "from_email": from_email,
        "reply_to_name": reply_name,
        "reply_to_email": reply_email,
        "subject": headers.get("subject", "").strip(),
        "body": body,
    }


def _display_brand_matches(display_name: str, from_domain: str) -> list[tuple[str, str]]:
    """Brands mentioned in the display name when the sender domain is not official."""
    if not display_name:
        return []
    lowered = display_name.lower()
    tokens = {t for t in _TOKEN_SPLIT_RE.split(lowered) if t}
    compact = re.sub(r"[^a-z0-9]+", "", lowered)
    main_domain = registrable_domain(from_domain) if from_domain else ""
    matches: list[tuple[str, str]] = []
    for brand, official in BRAND_OFFICIAL_DOMAINS.items():
        if main_domain and main_domain in official:
            continue
        if brand in tokens or (len(brand) >= 5 and brand in compact):
            matches.append((brand, sorted(official)[0]))
    return matches


def _is_known_official_domain(domain: str) -> bool:
    if not domain:
        return False
    if registrable_domain(domain) in _ALL_OFFICIAL_DOMAINS:
        return True
    return domain.endswith((".gov.in", ".nic.in", ".gov", ".ac.in", ".mil.in"))


def _has_unnegated_request(pattern: re.Pattern, text: str) -> bool:
    for match in pattern.finditer(text):
        prefix = text[max(0, match.start() - 25):match.start()]
        if _NEGATION_PREFIX_RE.search(prefix):
            continue
        if _NEGATED_ACTION_RE.search(match.group(0)):
            continue
        return True
    return False


def analyze_email(email_text: str, sender_email: str = "") -> dict:
    """Analyse a pasted email and return the standard ScamShield result dict."""
    parsed = parse_email(email_text)
    from_display_name = parsed["from_display_name"]
    from_email = parsed["from_email"]
    if (sender_email or "").strip():
        from_email = sender_email.strip().lower()
        if not from_display_name:
            from_display_name = ""
    reply_to_email = parsed["reply_to_email"]
    subject = parsed["subject"]
    body = parsed["body"]

    from_domain = from_email.split("@", 1)[1] if "@" in from_email else ""
    reply_to_domain = reply_to_email.split("@", 1)[1] if "@" in reply_to_email else ""

    combined = (subject + "\n" + body).strip() if subject else body
    lowered = combined.lower()

    rules = message_rule_analysis(combined)
    score = int(rules["score"])
    reasons: list[str] = list(rules["reasons"])
    recommendations: list[str] = list(rules["recommendations"])
    findings: list[str] = []

    # ---- Sender domain checks -------------------------------------------
    if from_domain:
        main_domain = registrable_domain(from_domain)
        if from_domain in FREE_EMAIL_DOMAINS:
            score += 6
            reasons.append(
                f"The sender uses a free public email service ({from_domain}). "
                "Banks, government offices and large companies normally write from their own official domain."
            )
            recommendations.append(
                "Verify the sender through the organisation's official app, website or a phone number you find yourself."
            )
            findings.append("free_email_sender")

        if "xn--" in from_domain:
            score += 15
            reasons.append("The sender domain uses punycode (xn--), which can disguise look-alike characters in a domain name.")
            recommendations.append("Do not trust the domain name. Type the organisation's official address manually.")
            findings.append("punycode_sender_domain")

        tld = from_domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            score += 12
            reasons.append(
                f"The sender domain ends with '.{tld}', an ending commonly used by cheap phishing domains. "
                "It is not proof of fraud, but it deserves extra caution."
            )
            recommendations.append("Check the domain carefully against the organisation's official website before clicking anything.")
            findings.append("suspicious_sender_tld")

        if from_domain.count("-") >= 2:
            score += 6
            reasons.append("The sender domain contains multiple hyphens, a common pattern in look-alike phishing domains.")
            findings.append("hyphenated_sender_domain")

        brand_matches = find_brand_impersonation(from_domain, "")
        if brand_matches:
            score += 30
            brand_text = ", ".join(f"'{brand}' (official domain: {official})" for brand, official in brand_matches[:3])
            reasons.append(
                f"The sender domain '{from_domain}' contains the brand name {brand_text} "
                "but is NOT an official domain of that organisation. This is a strong sign of brand impersonation."
            )
            recommendations.append(
                "Do not trust the display name, logo or sender name. Always read the full address after the @ symbol."
            )
            findings.append("sender_brand_impersonation")
        else:
            display_matches = _display_brand_matches(from_display_name, from_domain)
            if display_matches:
                score += 25
                brand_text = ", ".join(f"'{brand}' (official domain: {official})" for brand, official in display_matches[:3])
                reasons.append(
                    f"The sender display name claims to be {brand_text}, but the email address domain "
                    f"'{from_domain}' does not belong to that organisation."
                )
                recommendations.append(
                    "Treat the display name as unverified text. Contact the organisation only through its official app or website."
                )
                findings.append("display_name_impersonation")
            else:
                if _is_known_official_domain(from_domain):
                    pass
                elif any(phrase in from_display_name.lower() for phrase in AUTHORITY_PHRASES):
                    score += 15
                    reasons.append(
                        "The sender display name uses an authority / customer-care phrase, "
                        "but the email domain is not an official government or organisation domain."
                    )
                    recommendations.append("Government offices and banks do not ask for payments or credentials by email. Verify independently.")
                    findings.append("authority_display_name")

    # ---- Reply-To mismatch ----------------------------------------------
    if from_domain and reply_to_domain and reply_to_domain != from_domain:
        score += 15
        reasons.append(
            f"The Reply-To address goes to a different domain ('{reply_to_domain}'), so replies would reach someone "
            "other than the visible sender. This is a common trick in spoofed emails."
        )
        recommendations.append("Do not reply to this email. Contact the organisation only through its official app or website.")
        findings.append("reply_to_mismatch")

    # ---- Credential / secret request ------------------------------------
    if any(_has_unnegated_request(pattern, combined) for pattern in _CREDENTIAL_PATTERNS):
        score += 20
        reasons.append(
            "The email asks you to provide or confirm sensitive credentials such as a password, PIN, CVV or card number. "
            "Genuine organisations never ask for these by email."
        )
        recommendations.append(
            "Never enter your password, PIN, CVV or card details from a link in an email. Type the official website address yourself."
        )
        findings.append("credential_request")

    # ---- Dangerous attachments ------------------------------------------
    attachment_hits: list[str] = []
    for extension in _ATTACHMENT_RE.findall(combined):
        ext = extension.lower()
        if ext not in attachment_hits:
            attachment_hits.append(ext)
    if attachment_hits or _MACRO_RE.search(combined):
        score += 15
        if attachment_hits:
            ext_text = ", ".join("." + ext for ext in attachment_hits[:4])
            reasons.append(
                f"The email mentions potentially dangerous attachment types ({ext_text}) "
                "that are commonly used to deliver malware or fake invoices."
            )
        else:
            reasons.append(
                "The email asks you to enable macros or open a password-protected attachment — "
                "a common way to hide malware or fake documents."
            )
        recommendations.append(
            "Do not open unexpected attachments. Never enable macros in documents received by email."
        )
        findings.append("dangerous_attachment")

    # ---- Links embedded in the email ------------------------------------
    link_hosts = rules["link_hosts"]
    if link_hosts:
        recommendations.append(
            "Do not open links in unexpected emails. Open the organisation's official app or type its website address yourself."
        )

    final_score = min(100, max(0, score))

    if not reasons:
        reasons.append(
            "No common phishing or scam warning signs were found in this email's sender details, subject or content."
        )
    if final_score < 30:
        recommendations.append(
            "Still verify unexpected requests through an official phone number or app, and never share OTPs, "
            "passwords or card details by email."
        )
    if final_score >= 45:
        recommendations.append(
            "If you already clicked a link or shared details, change the password immediately and report at "
            "cybercrime.gov.in or call 1930."
        )

    detection_method = [
        "Rule-based email header and sender analysis",
        "Rule-based scam text pattern analysis (Message Checker rules)",
        "Embedded link analysis (Link Checker rules)",
    ]
    extra = {
        "details": {
            "from_display_name": from_display_name or "Not provided",
            "from_email": from_email or "Not provided",
            "from_domain": from_domain or "Not provided",
            "reply_to": reply_to_email or "Not provided",
            "headers_found": "Yes" if parsed["has_headers"] else "No",
            "rule_score": final_score,
            "matched_categories": rules["categories"],
            "suspicious_link_hosts": link_hosts,
            "attachment_mentions": ["." + ext for ext in attachment_hits],
            "findings": findings,
            "note": "Rule-based check only. A low score does not guarantee that an email is genuine.",
        }
    }
    return build_result(final_score, reasons, recommendations, detection_method, extra=extra)
