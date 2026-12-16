"""
Input validation helpers for ScamShield routes and modules.

All user-provided text and files pass through these helpers before any
analysis happens. They return clear, user-friendly error messages.
"""
from __future__ import annotations

import os
import re

MAX_URL_LENGTH = 2048
MIN_MESSAGE_LENGTH = 5
MAX_MESSAGE_LENGTH = 5000
MAX_JOB_DESCRIPTION_LENGTH = 5000
MAX_EMAIL_LENGTH = 10000
MIN_EMAIL_LENGTH = 10
MAX_PERMISSION_INPUT_LENGTH = 5000
MAX_PERMISSIONS = 200

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOST_RE = re.compile(r"^[a-z0-9\u00a1-\uffff]([a-z0-9\u00a1-\uffff\-]*[a-z0-9\u00a1-\uffff])?(\.[a-z0-9\u00a1-\uffff]([a-z0-9\u00a1-\uffff\-]*[a-z0-9\u00a1-\uffff])?)*\.?$", re.I)
_PERMISSION_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,80}$")


def validate_url_input(url: str) -> tuple[str, str | None]:
    """Validate and clean a URL typed by the user.

    Returns (cleaned_url, error_or_None). Does NOT visit the URL.
    """
    if url is None:
        return "", "Please enter a URL or website address."
    cleaned = str(url).strip()
    if not cleaned:
        return "", "Please enter a URL or website address."
    if len(cleaned) > MAX_URL_LENGTH:
        return "", f"URL is too long (maximum {MAX_URL_LENGTH} characters)."
    if _CONTROL_CHARS_RE.search(cleaned):
        return "", "URL contains invalid characters."
    if any(ch.isspace() for ch in cleaned):
        return "", "URL must not contain spaces."

    scheme_match = _SCHEME_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in ("http", "https"):
            return "", "Only http:// and https:// web links can be checked."
        rest = cleaned[scheme_match.end():].lstrip("/")
        host_part = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    else:
        host_part = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]

    host_part = host_part.split("@")[-1]
    if host_part.startswith("["):
        host = host_part
    else:
        host = host_part.split(":", 1)[0]
    host = host.strip().lower()
    if not host:
        return "", "URL is missing a website name."
    is_ipv4 = bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host))
    if is_ipv4:
        if not all(0 <= int(p) <= 255 for p in host.split(".")):
            return "", "URL contains an invalid IP address."
    elif host.startswith("[") and ":" in host:
        pass  # IPv6 literal
    elif "." not in host:
        return "", "Please enter a complete website address such as example.com or https://example.com."
    elif not _HOST_RE.match(host):
        return "", "URL contains an invalid website name."
    return cleaned, None


def validate_message_input(text: str) -> tuple[str, str | None]:
    """Validate SMS / WhatsApp message text. Message is processed only in memory."""
    if text is None:
        return "", "Please paste the message you want to check."
    cleaned = str(text).strip()
    if not cleaned:
        return "", "Please paste the message you want to check."
    if len(cleaned) < MIN_MESSAGE_LENGTH:
        return "", "Message is too short to analyse. Please paste the complete message."
    if len(cleaned) > MAX_MESSAGE_LENGTH:
        return "", f"Message is too long (maximum {MAX_MESSAGE_LENGTH} characters)."
    return cleaned, None


def validate_email_input(text: str) -> tuple[str, str | None]:
    """Validate pasted email content. Email text is processed only in memory."""
    if text is None:
        return "", "Please paste the email content you want to check."
    cleaned = str(text).strip()
    if not cleaned:
        return "", "Please paste the email content you want to check."
    if len(cleaned) < MIN_EMAIL_LENGTH:
        return "", "Email content is too short to analyse. Paste the full email (headers and body)."
    if len(cleaned) > MAX_EMAIL_LENGTH:
        return "", f"Email content is too long (maximum {MAX_EMAIL_LENGTH} characters)."
    return cleaned, None


def validate_job_input(description: str) -> tuple[str, str | None]:
    """Validate the job description field (main required field)."""
    if description is None:
        return "", "Please paste the job offer description."
    cleaned = str(description).strip()
    if not cleaned:
        return "", "Please paste the job offer description."
    if len(cleaned) < 10:
        return "", "Job description is too short. Paste the full offer message or description."
    if len(cleaned) > MAX_JOB_DESCRIPTION_LENGTH:
        return "", f"Job description is too long (maximum {MAX_JOB_DESCRIPTION_LENGTH} characters)."
    return cleaned, None


def parse_permissions_input(text: str) -> tuple[list[str], str | None]:
    """Parse manually typed Android permissions.

    Accepts short names (READ_SMS), full names (android.permission.READ_SMS) or
    a mix separated by new lines, commas, semicolons or spaces.
    """
    if text is None:
        return [], None
    if len(text) > MAX_PERMISSION_INPUT_LENGTH:
        return [], "Permission list is too long (maximum 5000 characters)."
    tokens = [t for t in re.split(r"[\s,;]+", text.strip()) if t]
    permissions: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        name = token.strip().strip("'\"").upper()
        if name.startswith("ANDROID.PERMISSION."):
            name = name[len("ANDROID.PERMISSION."):]
        if not _PERMISSION_NAME_RE.match(name):
            return [], f"'{token[:40]}' does not look like an Android permission name."
        if name not in seen:
            seen.add(name)
            permissions.append(name)
        if len(permissions) > MAX_PERMISSIONS:
            return [], f"Too many permissions (maximum {MAX_PERMISSIONS})."
    return permissions, None


def safe_extension(filename: str) -> str:
    """Return the lower-case file extension including the dot."""
    return os.path.splitext((filename or "").strip())[1].lower()


def validate_upload_metadata(filename: str, file_size: int, allowed_extensions: set[str], max_bytes: int, file_label: str = "File") -> str | None:
    """Check extension and size before saving an uploaded file."""
    ext = safe_extension(filename)
    if not ext or ext not in allowed_extensions:
        allowed_text = ", ".join(sorted(e.lstrip(".").upper() for e in allowed_extensions))
        return f"Invalid file type. Only {allowed_text} files are allowed for {file_label.lower()}."
    if file_size is None or file_size <= 0:
        return f"The uploaded {file_label.lower()} is empty."
    if file_size > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        return f"File is too large. Maximum allowed size is {limit_mb:.0f} MB."
    return None
