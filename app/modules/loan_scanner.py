"""
MODULE 3 - LOAN APP SCANNER

Static analysis of Android loan applications using:
  1. Androguard (reads the APK manifest and extracts permissions)
  2. Rule-based permission and combination risk scoring

SECURITY:
  - Uploaded APK files are NEVER installed and NEVER executed.
  - Only the manifest / permission list (static data) is read.
  - The APK file is deleted by the route right after analysis.
  - Permissions alone do NOT prove that an app is malicious.
"""
from __future__ import annotations

import zipfile

from app.scoring import build_result

MAX_APK_SIZE = 25 * 1024 * 1024  # 25 MB

# Permission (short name) -> (fixed points, simple explanation)
PERMISSION_RISKS = {
    "READ_SMS": (18, "Can read your SMS messages, including bank alerts and OTPs."),
    "RECEIVE_SMS": (15, "Can receive and read incoming SMS, including OTPs."),
    "SEND_SMS": (15, "Can send SMS from your phone, which may cause hidden charges."),
    "READ_CONTACTS": (15, "Can read your contact list, which may be misused to harass your contacts."),
    "WRITE_CONTACTS": (10, "Can change your contacts."),
    "READ_CALL_LOG": (15, "Can read your call history."),
    "WRITE_CALL_LOG": (12, "Can change your call history."),
    "PROCESS_OUTGOING_CALLS": (10, "Can monitor or redirect your outgoing calls."),
    "CALL_PHONE": (8, "Can make phone calls without asking you."),
    "READ_PHONE_STATE": (12, "Can read phone and SIM identity details."),
    "ACCESS_FINE_LOCATION": (10, "Can track your precise location."),
    "ACCESS_COARSE_LOCATION": (5, "Can access your approximate location."),
    "CAMERA": (10, "Can use your camera."),
    "RECORD_AUDIO": (10, "Can record audio using your microphone."),
    "READ_EXTERNAL_STORAGE": (5, "Can read files stored on your phone."),
    "WRITE_EXTERNAL_STORAGE": (5, "Can modify files stored on your phone."),
    "GET_ACCOUNTS": (10, "Can see accounts saved on your phone (for example your Google account)."),
    "SYSTEM_ALERT_WINDOW": (15, "Can draw over other apps, which may be used to show fake screens or lock your phone."),
    "REQUEST_INSTALL_PACKAGES": (12, "Can install other apps, which may download unwanted loan apps."),
    "RECEIVE_BOOT_COMPLETED": (5, "Can start automatically when your phone is switched on."),
    "QUERY_ALL_PACKAGES": (4, "Can see all apps installed on your phone."),
    "READ_CALENDAR": (3, "Can read your calendar."),
}

# Risky permission combinations. Each entry lists required permission groups
# (a group is satisfied if ANY permission in the set is present).
RISKY_COMBINATIONS = [
    {
        "id": "contacts_sms_call_log",
        "label": "Contacts + SMS + Call logs",
        "all_of": [{"READ_CONTACTS"}, {"READ_SMS", "RECEIVE_SMS"}, {"READ_CALL_LOG", "WRITE_CALL_LOG"}],
        "weight": 25,
        "explanation": (
            "Contacts + SMS + Call logs: together these permissions let the app collect your contact list "
            "and read your messages and call history. Predatory loan apps commonly misuse this to shame "
            "borrowers and contact their friends and family."
        ),
    },
    {
        "id": "sms_phone_state",
        "label": "SMS + Phone state",
        "all_of": [{"READ_SMS", "RECEIVE_SMS"}, {"READ_PHONE_STATE"}],
        "weight": 15,
        "explanation": (
            "SMS + Phone state: this combination lets the app read OTP / verification messages and identify "
            "your device and SIM. It is a common pattern in fraudulent loan apps."
        ),
    },
    {
        "id": "contacts_location_sms",
        "label": "Contacts + Location + SMS",
        "all_of": [{"READ_CONTACTS"}, {"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"}, {"READ_SMS", "RECEIVE_SMS"}],
        "weight": 20,
        "explanation": (
            "Contacts + Location + SMS: the app can access your contacts, track your location and read your "
            "messages together. A loan app asking for all three at once is a serious privacy concern."
        ),
    },
]

PERMISSION_NOTE = (
    "Permissions alone do not prove an app is malicious. Genuine apps may request some of these permissions, "
    "so also check the app's developer, reviews, official Play Store listing and RBI/NBFC registration."
)


def normalize_permissions(permissions: list[str]) -> list[str]:
    """Clean and de-duplicate permission names (removes android.permission. prefix)."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for perm in permissions or []:
        name = str(perm).strip().upper()
        if name.startswith("ANDROID.PERMISSION."):
            name = name[len("ANDROID.PERMISSION."):]
        if not name:
            continue
        if name not in seen:
            seen.add(name)
            cleaned.append(name)
    return cleaned


def _risk_key(permission: str) -> str:
    """Short permission name used for risk lookup (e.g. com.x.permission.FOO -> FOO)."""
    return permission.split(".")[-1]


def analyze_permissions(permissions: list[str], source: str = "Manual permission list", app_info: dict | None = None) -> dict:
    """Score a permission list and return the standard ScamShield result dictionary."""
    normalized = normalize_permissions(permissions)
    score = 0
    reasons: list[str] = []
    recommendations: list[str] = []
    risky_details: list[dict] = []
    matched_combinations: list[str] = []
    short_names = {_risk_key(p) for p in normalized}

    for permission in normalized:
        key = _risk_key(permission)
        if key in PERMISSION_RISKS:
            points, description = PERMISSION_RISKS[key]
            score += points
            risky_details.append({"permission": key, "points": points, "description": description})
            reasons.append(f"{key}: {description}")

    for combination in RISKY_COMBINATIONS:
        satisfied = all(bool(group & short_names) for group in combination["all_of"])
        if satisfied:
            score += combination["weight"]
            matched_combinations.append(combination["label"])
            reasons.append(combination["explanation"])

    if not risky_details and not matched_combinations:
        reasons.append("No high-risk permissions were found in this permission list.")

    if risky_details or matched_combinations:
        recommendations.append(
            "Prefer loan apps from RBI-regulated banks/NBFCs listed on the official Play Store, and avoid apps shared through APK files or unknown links."
        )
    if {"READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG"} & short_names:
        recommendations.append(
            "A loan app does not need your contacts, SMS or call logs to give a loan. Deny these permissions, or uninstall the app and use a regulated lender instead."
        )
    if "SYSTEM_ALERT_WINDOW" in short_names or "REQUEST_INSTALL_PACKAGES" in short_names:
        recommendations.append(
            "Be very careful with apps that can draw over other apps or install other apps. Remove the permission or uninstall the app."
        )
    if not recommendations:
        recommendations.append(
            "Permissions look normal, but still download loan apps only from the official Play Store and check the lender's RBI registration."
        )
    recommendations.append(PERMISSION_NOTE)
    if score >= 30:
        recommendations.append(
            "If you already installed a suspicious loan app, uninstall it, revoke its permissions, and report it at cybercrime.gov.in or call 1930."
        )

    detection_method = [
        "Static APK permission analysis (Androguard)" if source.startswith("APK") else "Manual permission list analysis",
        "Rule-based permission and combination risk scoring",
    ]
    extra = {
        "details": {
            "source": source,
            "app_info": app_info or {},
            "permissions_checked": len(normalized),
            "risky_permissions": risky_details,
            "risky_combinations": matched_combinations,
            "permission_note": PERMISSION_NOTE,
        }
    }
    return build_result(min(100, score), reasons, recommendations, detection_method, extra=extra)


def extract_permissions_from_apk(apk_path: str) -> tuple[list[str], dict]:
    """Read package metadata and permissions from an APK using Androguard.

    This is a STATIC read of AndroidManifest.xml. The APK is never installed
    or executed. Raises ValueError with a clear message when the file is not a
    valid APK.
    """
    if not zipfile.is_zipfile(apk_path):
        raise ValueError("The file is not a valid APK (it is not an Android package archive).")
    try:
        with zipfile.ZipFile(apk_path) as archive:
            names = set(archive.namelist())
    except zipfile.BadZipFile as exc:
        raise ValueError("The file is not a valid APK (damaged archive).") from exc
    if "AndroidManifest.xml" not in names:
        raise ValueError("The file is not a valid APK (AndroidManifest.xml is missing).")

    try:
        from loguru import logger as androguard_logger

        androguard_logger.remove()
    except Exception:
        pass

    try:
        from androguard.core.apk import APK

        apk = APK(apk_path)
        permissions = apk.get_permissions() or []
        app_info = {
            "package": apk.get_package() or "Unknown",
            "app_name": apk.get_app_name() or "Unknown",
            "min_sdk": str(apk.get_min_sdk_version() or "Unknown"),
            "target_sdk": str(apk.get_target_sdk_version() or "Unknown"),
        }
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Could not read the APK manifest. The file may be corrupted or use an unsupported format.") from exc
    return normalize_permissions(permissions), app_info


def analyze_apk(apk_path: str) -> dict:
    """Analyse an APK file (static only) and return the standard result dictionary."""
    permissions, app_info = extract_permissions_from_apk(apk_path)
    result = analyze_permissions(permissions, source="APK upload (Androguard static manifest read)", app_info=app_info)
    if not permissions:
        result["reasons"] = ["The APK declares no permissions that this scanner evaluates."]
    return result
