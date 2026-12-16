"""Unit tests for the five checker modules, validators and feature extraction.

These tests use fresh example inputs (not copied from the demo training data)
and never touch the real database or the real uploads/ folder.
"""
from __future__ import annotations

import json
from pathlib import Path

import cv2
import numpy as np
import pytest
from PIL import Image

from app.modules.deepfake_checker import (
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_VIDEO_EXTENSIONS,
    DISCLAIMER,
    MAX_IMAGE_SIZE,
    MAX_VIDEO_SIZE,
    analyze_image,
    analyze_media,
)
from app.modules.job_checker import analyze_job_offer
from app.modules.link_checker import analyze_link
from app.modules.loan_scanner import (
    MAX_APK_SIZE,
    PERMISSION_NOTE,
    analyze_apk,
    analyze_permissions,
)
from app.modules.mail_checker import analyze_email, parse_email
from app.modules.message_checker import analyze_message, rule_analysis
from utils.features import (
    FEATURE_NAMES,
    extract_url_features,
    find_brand_impersonation,
    parse_url,
    registrable_domain,
)
from utils.validators import (
    parse_permissions_input,
    safe_extension,
    validate_email_input,
    validate_job_input,
    validate_message_input,
    validate_upload_metadata,
    validate_url_input,
)

ROOT = Path(__file__).resolve().parent.parent
VALID_LEVELS = {"SAFE", "SUSPICIOUS", "DANGEROUS"}


def _assert_result_shape(result: dict):
    assert set(["risk_level", "risk_score", "reasons", "recommendations", "detection_method"]).issubset(result.keys())
    assert result["risk_level"] in VALID_LEVELS
    assert isinstance(result["risk_score"], int)
    assert 0 <= result["risk_score"] <= 100
    assert isinstance(result["reasons"], list) and result["reasons"]
    assert isinstance(result["recommendations"], list) and result["recommendations"]
    assert isinstance(result["detection_method"], list) and result["detection_method"]


# ---------------------------------------------------------------------------
# Validators & URL features
# ---------------------------------------------------------------------------

def test_validate_url_input_accepts_and_cleans_urls():
    cleaned, error = validate_url_input("  https://www.example.com/path?q=1  ")
    assert error is None
    assert cleaned == "https://www.example.com/path?q=1"


@pytest.mark.parametrize(
    "bad_url, expected_fragment",
    [
        ("", "Please enter a URL"),
        ("   ", "Please enter a URL"),
        ("ftp://example.com/file", "Only http:// and https://"),
        ("javascript:alert(1)", "Only http:// and https://"),
        ("https://exa mple.com", "must not contain spaces"),
        ("justaword", "complete website address"),
        ("http://999.1.1.1/login", "invalid IP address"),
        ("http://", "missing a website name"),
    ],
)
def test_validate_url_input_rejects_bad_input(bad_url, expected_fragment):
    cleaned, error = validate_url_input(bad_url)
    assert error is not None
    assert expected_fragment.lower() in error.lower()


def test_validate_url_input_handles_ports_and_userinfo():
    assert validate_url_input("http://example.com:8080/login")[1] is None
    assert validate_url_input("http://user:pass@example.com/")[1] is None
    assert validate_url_input("http://192.168.1.10/login")[1] is None


def test_validate_message_and_job_input():
    assert validate_message_input("hello")[1] is None
    _, err = validate_message_input("hi")
    assert err is not None and "too short" in err.lower()
    assert validate_message_input("")[1] is not None
    assert validate_message_input("x" * 5001)[1] is not None

    assert validate_job_input("We are hiring a software engineer in Pune.")[1] is None
    assert validate_job_input("short")[1] is not None
    assert validate_job_input("x" * 5001)[1] is not None

    assert validate_email_input("From: a@example.com Subject: Hello there")[1] is None
    _, email_err = validate_email_input("hi")
    assert email_err is not None and "too short" in email_err.lower()
    assert validate_email_input("")[1] is not None
    assert validate_email_input("x" * 10001)[1] is not None


def test_parse_permissions_input_accepts_mixed_formats():
    permissions, error = parse_permissions_input(
        "android.permission.READ_SMS, READ_CONTACTS;android.permission.READ_CALL_LOG\nCAMERA"
    )
    assert error is None
    assert permissions == ["READ_SMS", "READ_CONTACTS", "READ_CALL_LOG", "CAMERA"]


def test_parse_permissions_input_deduplicates_and_rejects_junk():
    permissions, error = parse_permissions_input("READ_SMS android.permission.READ_SMS")
    assert error is None
    assert permissions == ["READ_SMS"]

    permissions, error = parse_permissions_input("$$$ not-a-permission")
    assert permissions == []
    assert error is not None and "does not look like" in error


def test_validate_upload_metadata():
    assert validate_upload_metadata("photo.png", 1024, {".png", ".jpg"}, 2048, "Image file") is None
    err = validate_upload_metadata("photo.gif", 1024, {".png", ".jpg"}, 2048, "Image file")
    assert err is not None and "Invalid file type" in err
    err = validate_upload_metadata("photo.png", 2049, {".png"}, 2048, "Image file")
    assert err is not None and "too large" in err.lower()
    err = validate_upload_metadata("photo.png", 0, {".png"}, 2048, "Image file")
    assert err is not None and "empty" in err.lower()
    assert safe_extension("MY.PHOTO.JPG") == ".jpg"
    assert ALLOWED_IMAGE_EXTENSIONS == {".jpg", ".jpeg", ".png"}
    assert ALLOWED_VIDEO_EXTENSIONS == {".mp4"}
    assert MAX_IMAGE_SIZE == 10 * 1024 * 1024
    assert MAX_VIDEO_SIZE == 25 * 1024 * 1024
    assert MAX_APK_SIZE == 25 * 1024 * 1024


def test_url_features_and_helpers():
    features = dict(zip(FEATURE_NAMES, extract_url_features("http://192.168.10.20:8080/a//b?x=1")))
    assert len(features) == 20
    assert features["has_ip"] == 1.0
    assert features["uses_https"] == 0.0
    assert features["has_nonstandard_port"] == 1.0
    assert features["double_slash_in_path"] == 1.0
    assert features["num_query_params"] == 1.0

    short_features = dict(zip(FEATURE_NAMES, extract_url_features("https://bit.ly/abc123")))
    assert short_features["is_shortened"] == 1.0

    impersonation = dict(zip(FEATURE_NAMES, extract_url_features("http://sbi-kyc-update.online/login")))
    assert impersonation["brand_in_non_official_domain"] == 1.0
    assert impersonation["suspicious_tld"] == 1.0
    assert impersonation["hyphen_in_domain"] == 1.0
    assert impersonation["suspicious_keyword_count"] >= 2.0

    official = dict(zip(FEATURE_NAMES, extract_url_features("https://www.sbi.co.in/login")))
    assert official["brand_in_non_official_domain"] == 0.0

    assert registrable_domain("login.secure.sbi.co.in") == "sbi.co.in"
    assert registrable_domain("sbi-kyc-update.online") == "sbi-kyc-update.online"
    assert parse_url("example.com/path")["host"] == "example.com"
    assert find_brand_impersonation("sbi-kyc-update.online", "/login")
    assert find_brand_impersonation("www.sbi.co.in", "/login") == []


# ---------------------------------------------------------------------------
# Module 1 - Link Checker
# ---------------------------------------------------------------------------

def test_link_checker_safe_official_site():
    result = analyze_link("https://www.google.com")
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"
    assert result["risk_score"] < 30
    assert result["details"]["host"] == "www.google.com"
    assert result["details"]["https"] is True


def test_link_checker_detects_fake_bank_domain():
    result = analyze_link("http://sbi-kyc-update.online/login")
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert result["risk_score"] >= 70
    joined = " ".join(result["reasons"]).lower()
    assert "sbi" in joined or "brand" in joined or "impersonat" in joined
    assert result["helpline"]["number"] == "1930"
    assert result["details"]["registrable_domain"] == "sbi-kyc-update.online"


def test_link_checker_detects_fake_upi_cashback_domain():
    result = analyze_link("http://phonepe-cashback-offer.xyz/upi-verify")
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert result["details"]["ml_probability_percent"] is not None
    assert len(result["detection_method"]) >= 3


def test_link_checker_flags_shortened_and_ip_links():
    short = analyze_link("https://bit.ly/3xYzAbC")
    _assert_result_shape(short)
    assert short["risk_level"] in ("SUSPICIOUS", "DANGEROUS")
    assert short["risk_score"] >= 30

    ip_link = analyze_link("http://192.168.10.5/login")
    _assert_result_shape(ip_link)
    assert ip_link["risk_level"] in ("SUSPICIOUS", "DANGEROUS")
    assert ip_link["risk_score"] >= 50
    assert "ip" in " ".join(ip_link["reasons"]).lower()


def test_link_checker_official_sbi_login_is_safe():
    result = analyze_link("https://www.sbi.co.in/login")
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"


# ---------------------------------------------------------------------------
# Module 2 - Message Checker
# ---------------------------------------------------------------------------

def test_message_checker_fake_kyc_message_is_dangerous():
    result = analyze_message(
        "Dear customer, your SBI YONO account will be blocked today. Complete your KYC "
        "immediately by clicking http://sbi-kyc-update.online/login and update your details."
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    categories = result["details"]["matched_categories"]
    assert "Fake KYC / Aadhaar update scam" in categories
    assert "sbi-kyc-update.online" in result["details"]["suspicious_link_hosts"]
    assert result["helpline"]["number"] == "1930"


def test_message_checker_digital_arrest_message_is_dangerous():
    result = analyze_message(
        "This is Inspector Sharma from the CBI. A money laundering case has been registered "
        "against you. Stay on the video call and do not tell anyone. Transfer Rs 50000 to the "
        "government verification account immediately to avoid arrest."
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert "Digital arrest / fake police scam" in result["details"]["matched_categories"]
    # Secrecy + urgency + payment + police impersonation should all contribute.
    assert result["details"]["rule_score"] >= 90


def test_message_checker_otp_theft_attempt_is_flagged():
    result = analyze_message(
        "Dear customer, to verify your recent transaction please share the OTP sent to your mobile number."
    )
    _assert_result_shape(result)
    assert result["risk_level"] in ("SUSPICIOUS", "DANGEROUS")
    assert result["risk_score"] >= 30
    assert "OTP theft attempt" in result["details"]["matched_categories"]


def test_message_checker_legitimate_otp_message_is_safe():
    result = analyze_message("123456 is your OTP for login. Do not share this OTP with anyone.")
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"
    assert result["risk_score"] < 30
    assert "OTP theft attempt" not in result["details"]["matched_categories"]


def test_message_checker_task_scam_is_dangerous():
    result = analyze_message(
        "Work from home part time job! Earn Rs 3000 per day by completing simple hotel review "
        "tasks on Telegram. Pay refundable registration fee of Rs 500 to start. Limited slots "
        "available, apply immediately!"
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    categories = result["details"]["matched_categories"]
    assert "Task-based earning scam" in categories
    assert "Suspicious payment request" in categories


def test_message_checker_legitimate_messages_are_safe():
    greeting = analyze_message("Hi, how are you? Let us meet for coffee tomorrow evening at 6 pm near the metro station.")
    _assert_result_shape(greeting)
    assert greeting["risk_level"] == "SAFE"
    assert greeting["details"]["matched_categories"] == []

    bank_alert = analyze_message(
        "Rs. 5000 credited to your account XX1234 on 14-12-2026 by salary. Available balance Rs. 25000."
    )
    _assert_result_shape(bank_alert)
    assert bank_alert["risk_level"] == "SAFE"
    assert bank_alert["details"]["matched_categories"] == []


def test_message_rule_analysis_does_not_flag_harmless_parcel_notice():
    rules = rule_analysis("Your order has been delivered. Thank you for shopping with us.")
    assert rules["categories"] == []
    assert rules["score"] == 0


# ---------------------------------------------------------------------------
# Module 3 - Mail Checker
# ---------------------------------------------------------------------------

def test_parse_email_extracts_headers_and_body():
    parsed = parse_email(
        'From: "Priya Sharma" <priya@example.com>\r\n'
        "Reply-To: other@example.org\n"
        "Subject: Hello\n"
        "  world\n"
        "\n"
        "Body line one.\nBody line two."
    )
    assert parsed["has_headers"] is True
    assert parsed["from_display_name"] == "Priya Sharma"
    assert parsed["from_email"] == "priya@example.com"
    assert parsed["reply_to_email"] == "other@example.org"
    assert parsed["subject"] == "Hello world"
    assert parsed["body"].startswith("Body line one.")

    plain = parse_email("Just a plain message body without any header lines.")
    assert plain["has_headers"] is False
    assert plain["from_email"] == ""
    assert plain["body"].startswith("Just a plain message")


def test_mail_checker_phishing_bank_email_is_dangerous():
    result = analyze_email(
        'From: "SBI Customer Care" <alerts@sbi-kyc-update.online>\n'
        "Reply-To: recovery.team@gmail.com\n"
        "Subject: Urgent: Your account will be blocked today\n"
        "\n"
        "Dear Customer, your SBI YONO account will be blocked today because your KYC is incomplete. "
        "Complete your KYC immediately by clicking http://sbi-kyc-update.online/login and enter your "
        "net banking password and debit card PIN to verify your account."
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert result["helpline"]["number"] == "1930"
    findings = result["details"]["findings"]
    assert "sender_brand_impersonation" in findings
    assert "reply_to_mismatch" in findings
    assert "credential_request" in findings
    assert "Fake KYC / Aadhaar update scam" in result["details"]["matched_categories"]
    assert "sbi-kyc-update.online" in result["details"]["suspicious_link_hosts"]
    assert result["details"]["from_domain"] == "sbi-kyc-update.online"
    assert result["details"]["reply_to"] == "recovery.team@gmail.com"


def test_mail_checker_genuine_emails_are_safe():
    personal = analyze_email(
        "From: Priya Sharma <priya.sharma@gmail.com>\n"
        "Subject: Meeting notes for tomorrow\n"
        "\n"
        "Hi, please find the meeting notes in our shared folder. Let us review them at 4 pm tomorrow "
        "in the conference room. Thanks, Priya"
    )
    _assert_result_shape(personal)
    assert personal["risk_level"] == "SAFE"
    assert personal["risk_score"] < 30
    assert personal["details"]["findings"] == ["free_email_sender"]

    official_bank = analyze_email(
        'From: "HDFC Bank" <alerts@hdfcbank.com>\n'
        "Subject: Transaction alert\n"
        "\n"
        "Rs. 5000 credited to your account XX1234 on 14-12-2026 by salary. Available balance Rs. 25000."
    )
    _assert_result_shape(official_bank)
    assert official_bank["risk_level"] == "SAFE"
    assert "sender_brand_impersonation" not in official_bank["details"]["findings"]
    assert "display_name_impersonation" not in official_bank["details"]["findings"]


def test_mail_checker_display_name_spoofing_and_attachment():
    result = analyze_email(
        'From: "HDFC Bank Customer Care" <hdfcbank.support@secure-mail.xyz>\n'
        "Subject: Invoice copy\n"
        "\n"
        "Please find attached invoice.pdf.exe. Enable macros to view the payment details."
    )
    _assert_result_shape(result)
    assert result["risk_level"] in ("SUSPICIOUS", "DANGEROUS")
    findings = result["details"]["findings"]
    assert "display_name_impersonation" in findings
    assert "suspicious_sender_tld" in findings
    assert "dangerous_attachment" in findings
    assert ".exe" in result["details"]["attachment_mentions"]


def test_mail_checker_explicit_sender_email_overrides_header():
    result = analyze_email(
        "Dear Sir, please review the attached details for our meeting tomorrow.",
        sender_email="accounts@paytm-kyc-verify.xyz",
    )
    _assert_result_shape(result)
    assert result["risk_level"] in ("SUSPICIOUS", "DANGEROUS")
    assert result["details"]["from_domain"] == "paytm-kyc-verify.xyz"
    findings = result["details"]["findings"]
    assert "sender_brand_impersonation" in findings
    assert "suspicious_sender_tld" in findings
    assert "hyphenated_sender_domain" in findings


# ---------------------------------------------------------------------------
# Module 4 - Loan App Scanner
# ---------------------------------------------------------------------------

def test_loan_scanner_flags_contacts_sms_call_log_combination():
    result = analyze_permissions(
        [
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.INTERNET",
        ]
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert result["risk_score"] >= 70
    assert "Contacts + SMS + Call logs" in result["details"]["risky_combinations"]
    assert result["details"]["permissions_checked"] == 4
    assert result["details"]["permission_note"] == PERMISSION_NOTE
    assert result["helpline"]["number"] == "1930"


def test_loan_scanner_normal_permissions_are_safe():
    result = analyze_permissions(["INTERNET", "ACCESS_NETWORK_STATE", "VIBRATE"])
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"
    assert result["risk_score"] == 0
    assert result["details"]["risky_permissions"] == []


def test_loan_scanner_lists_risky_permissions_with_points():
    result = analyze_permissions(["android.permission.RECEIVE_SMS", "android.permission.SYSTEM_ALERT_WINDOW"])
    _assert_result_shape(result)
    risky = {item["permission"]: item["points"] for item in result["details"]["risky_permissions"]}
    assert risky["RECEIVE_SMS"] == 15
    assert risky["SYSTEM_ALERT_WINDOW"] == 15
    assert result["risk_score"] == 30
    assert result["risk_level"] == "SUSPICIOUS"


def test_loan_scanner_rejects_invalid_apk_file(tmp_path):
    fake_apk = tmp_path / "fake.apk"
    fake_apk.write_bytes(b"this is definitely not an android package")
    with pytest.raises(ValueError) as excinfo:
        analyze_apk(str(fake_apk))
    assert "not a valid apk" in str(excinfo.value).lower()

    zip_without_manifest = tmp_path / "nomanifest.apk"
    import zipfile

    with zipfile.ZipFile(zip_without_manifest, "w") as archive:
        archive.writestr("hello.txt", "no manifest here")
    with pytest.raises(ValueError) as excinfo:
        analyze_apk(str(zip_without_manifest))
    assert "androidmanifest.xml is missing" in str(excinfo.value).lower()


# ---------------------------------------------------------------------------
# Module 4 - Job Offer Checker
# ---------------------------------------------------------------------------

def test_job_checker_fake_offer_is_dangerous():
    result = analyze_job_offer(
        description=(
            "Congratulations! You are selected for a work from home data entry job. "
            "Earn Rs 3000 per day. Pay registration fee of Rs 1500 to confirm your seat. "
            "No interview required. Send your Aadhaar card and bank details immediately."
        ),
        company_name="",
        recruiter_email="hrjobs2024@gmail.com",
        salary_offered="Rs 90,000 per month",
        payment_requested=True,
        interview_conducted="no",
        documents_requested=True,
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "DANGEROUS"
    assert result["risk_score"] == 100
    findings = result["details"]["findings"]
    assert "advance_payment" in findings
    assert "no_interview" in findings
    assert "personal_documents" in findings
    assert result["helpline"]["number"] == "1930"


def test_job_checker_genuine_offer_is_safe():
    result = analyze_job_offer(
        description=(
            "Infosys is hiring for the role of Systems Engineer at our Bengaluru office. "
            "The selection process includes an online aptitude test followed by technical and "
            "HR interviews. The annual CTC is Rs 8,00,000 per annum. Selected candidates will "
            "receive an official offer letter and will join after background checks at the office."
        ),
        company_name="Infosys",
        recruiter_email="careers@infosys.com",
        salary_offered="Rs 8,00,000 per annum",
        payment_requested=False,
        interview_conducted="yes",
        documents_requested=False,
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"
    assert result["risk_score"] < 30
    assert result["details"]["findings"] == []


def test_job_checker_gmail_recruiter_is_only_a_minor_warning():
    result = analyze_job_offer(
        description=(
            "Hello, we are a small graphic design studio looking for a junior designer. "
            "You will work on social media creatives and brand logos. Please reply with your portfolio."
        ),
        company_name="Pixel Studio",
        recruiter_email="pixelstudio.hr@gmail.com",
        interview_conducted="not_sure",
    )
    _assert_result_shape(result)
    assert result["risk_level"] == "SAFE"
    assert result["risk_score"] == 8
    assert "free_email" in result["details"]["findings"]


def test_job_checker_form_fields_add_weight():
    base = analyze_job_offer(
        description="We are a growing company hiring an accountant for our office in Pune.",
        company_name="Acme Traders",
        interview_conducted="yes",
    )
    with_fee = analyze_job_offer(
        description="We are a growing company hiring an accountant for our office in Pune.",
        company_name="Acme Traders",
        interview_conducted="yes",
        payment_requested=True,
    )
    assert base["risk_level"] == "SAFE"
    assert with_fee["risk_score"] >= base["risk_score"] + 35
    assert "advance_payment" in with_fee["details"]["findings"]


def test_job_checker_salary_parser_handles_annual_and_monthly_formats():
    annual_ok = analyze_job_offer(
        description="We are hiring an experienced software developer for our product team.",
        company_name="Example Tech",
        salary_offered="Rs 12,00,000 per annum",
        interview_conducted="yes",
    )
    assert "high_salary" not in annual_ok["details"]["findings"]

    monthly_too_high = analyze_job_offer(
        description="We are hiring an experienced software developer for our product team.",
        company_name="Example Tech",
        salary_offered="Rs 9,00,000 per month",
        interview_conducted="yes",
    )
    assert "high_salary" in monthly_too_high["details"]["findings"]


# ---------------------------------------------------------------------------
# Module 5 - Deepfake Checker
# ---------------------------------------------------------------------------

def _make_smooth_image(path: Path, fmt: str) -> Path:
    height, width = 180, 240
    y = np.linspace(20, 120, height, dtype=np.uint8)[:, None]
    x = np.linspace(40, 120, width, dtype=np.uint8)[None, :]
    blue = np.broadcast_to(y, (height, width))
    green = np.broadcast_to(x, (height, width))
    red = np.full((height, width), 80, dtype=np.uint8)
    rgb = np.dstack([red, green, blue])
    Image.fromarray(rgb, mode="RGB").save(path, format=fmt)
    return path


def _make_small_video(path: Path, frame_count: int = 8, size=(160, 120)) -> Path:
    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), 10.0, size)
    if not writer.isOpened():
        pytest.skip("mp4v video codec is not available in this OpenCV build")
    for index in range(frame_count):
        frame = np.full((size[1], size[0], 3), 30 + index * 12, dtype=np.uint8)
        writer.write(frame)
    writer.release()
    return path


def test_deepfake_checker_accepts_synthetic_png(tmp_path):
    image_path = _make_smooth_image(tmp_path / "sample.png", "PNG")
    result = analyze_image(str(image_path), "sample.png")
    _assert_result_shape(result)
    assert result["disclaimer"] == DISCLAIMER
    assert result["details"]["file_type"] == "Image (PNG)"
    assert result["details"]["dimensions"] == "240 x 180 pixels"
    assert "editing_tool_metadata" not in result["details"]["findings"]
    assert result["risk_level"] == "SAFE"


def test_deepfake_checker_image_metadata_marker_raises_score(tmp_path):
    jpg_path = _make_smooth_image(tmp_path / "photo.jpg", "JPEG")
    clean = analyze_image(str(jpg_path), "photo.jpg")
    assert "editing_tool_metadata" not in clean["details"]["findings"]

    marked_path = tmp_path / "marked.jpg"
    marked_path.write_bytes(jpg_path.read_bytes() + b"Adobe Photoshop CS6")
    result = analyze_image(str(marked_path), "marked.jpg")
    _assert_result_shape(result)
    assert "editing_tool_metadata" in result["details"]["findings"]
    assert result["risk_score"] >= 25
    assert result["risk_level"] in ("SAFE", "SUSPICIOUS", "DANGEROUS")
    assert result["disclaimer"] == DISCLAIMER


def test_deepfake_checker_rejects_corrupt_image(tmp_path):
    fake = tmp_path / "not_really.jpg"
    fake.write_text("this is plain text, not a photo", encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        analyze_media(str(fake), "not_really.jpg")
    assert "not a valid image" in str(excinfo.value).lower()


def test_deepfake_checker_rejects_unsupported_extension(tmp_path):
    gif = tmp_path / "anim.gif"
    gif.write_bytes(b"GIF89a")
    with pytest.raises(ValueError) as excinfo:
        analyze_media(str(gif), "anim.gif")
    assert "unsupported file type" in str(excinfo.value).lower()


def test_deepfake_checker_video_sampling(tmp_path):
    video_path = _make_small_video(tmp_path / "clip.mp4", frame_count=8)
    result = analyze_media(str(video_path), "clip.mp4")
    _assert_result_shape(result)
    assert result["disclaimer"] == DISCLAIMER
    assert result["details"]["file_type"] == "Video (MP4)"
    assert result["details"]["frames_sampled"] == 8
    assert result["details"]["dimensions"] == "160 x 120 pixels"


# ---------------------------------------------------------------------------
# Trained ML artifacts
# ---------------------------------------------------------------------------

def test_trained_model_artifacts_exist_with_metadata():
    models_dir = ROOT / "models"
    for name in ("url_model.joblib", "message_model.joblib"):
        assert (models_dir / name).is_file(), f"Missing trained model {name} - run train.py"
    for meta_name in ("url_model_meta.json", "message_model_meta.json"):
        meta = json.loads((models_dir / meta_name).read_text(encoding="utf-8"))
        metrics = meta.get("metrics") or meta.get("test_split_metrics")
        assert metrics is not None, f"{meta_name} has no metrics"
        for key in ("model", "training_rows", "test_rows", "note"):
            assert key in meta, f"{meta_name} missing {key}"
        for metric in ("accuracy", "precision", "recall", "f1_score"):
            assert 0.0 <= float(metrics[metric]) <= 1.0
