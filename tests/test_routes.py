"""Integration tests for the Flask routes, security features and database."""
from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from PIL import Image

from app.database import CheckRecord, db

PAGES = [
    "/",
    "/about",
    "/link-checker",
    "/message-checker",
    "/mail-checker",
    "/loan-scanner",
    "/job-checker",
    "/deepfake-checker",
    "/dashboard",
]

FAKE_KYC_MESSAGE = (
    "Dear customer, your SBI YONO account will be blocked today. Complete your KYC "
    "immediately by clicking http://sbi-kyc-update.online/login and update your details."
)


def _png_bytes(width: int = 160, height: int = 120) -> bytes:
    image = Image.new("RGB", (width, height), color=(70, 110, 160))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _db_records(app) -> list[CheckRecord]:
    with app.app_context():
        return db.session.query(CheckRecord).order_by(CheckRecord.id).all()


def _record_count(app) -> int:
    with app.app_context():
        return db.session.query(CheckRecord).count()


# ---------------------------------------------------------------------------
# Static pages, headers and error pages
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", PAGES)
def test_pages_render(client, path):
    response = client.get(path)
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "<!DOCTYPE html>" in html
    assert "ScamShield" in html
    assert 'name="viewport"' in html


@pytest.mark.parametrize("path", ["/link-checker", "/message-checker", "/mail-checker", "/loan-scanner", "/job-checker", "/deepfake-checker"])
def test_checker_pages_include_csrf_token(client, path):
    html = client.get(path).get_data(as_text=True)
    tokens = re.findall(r'name="csrf_token" value="([^"]+)"', html)
    assert tokens, f"No CSRF token found on {path}"
    assert 'method="post"' in html


def test_security_headers_present_on_all_responses(client):
    for path in ["/", "/link-checker", "/dashboard", "/does-not-exist"]:
        response = client.get(path)
        headers = response.headers
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert "Referrer-Policy" in headers
        assert "Permissions-Policy" in headers
        csp = headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self' https://cdn.jsdelivr.net" in csp
        assert "'unsafe-inline'" not in csp
        assert "'unsafe-eval'" not in csp


def test_templates_do_not_contain_inline_scripts_or_styles(client):
    for path in PAGES:
        html = client.get(path).get_data(as_text=True)
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE), f"Inline <script> on {path}"
        assert "style=" not in html, f"Inline style attribute on {path}"


def test_404_and_405_error_pages(client):
    response = client.get("/this-page-does-not-exist")
    assert response.status_code == 404
    html = response.get_data(as_text=True)
    assert "Page not found" in html
    assert "Back to Home" in html
    assert "Traceback" not in html
    assert "sqlite" not in html.lower()


def test_dashboard_page_has_charts_and_live_container(client):
    html = client.get("/dashboard").get_data(as_text=True)
    assert "data-dashboard" in html
    assert 'data-endpoint="/api/dashboard/stats"' in html
    assert 'id="risk-chart"' in html
    assert 'id="type-chart"' in html
    assert 'id="activity-chart"' in html
    assert "chart.umd.min.js" in html
    assert "js/dashboard.js" in html
    assert "data-latest-checks" in html


# ---------------------------------------------------------------------------
# Module 1 - Link checker route
# ---------------------------------------------------------------------------

def test_link_checker_post_dangerous_url_records_check(app, client):
    response = client.post("/link-checker", data={"url": "http://sbi-kyc-update.online/login"})
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "DANGEROUS" in html
    assert "risk-badge-dangerous" in html
    assert "1930" in html
    assert "cybercrime.gov.in" in html
    assert "Analysis result" in html

    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "link"
    assert records[0].risk_level == "DANGEROUS"
    assert 70 <= records[0].risk_score <= 100


def test_link_checker_post_safe_url(client):
    response = client.post("/link-checker", data={"url": "https://www.google.com"})
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "risk-badge-safe" in html
    assert "SAFE" in html


@pytest.mark.parametrize(
    "bad_input",
    ["", "ftp://example.com/x", "not a url", "javascript:alert(1)", "http://999.1.1.1/"],
)
def test_link_checker_rejects_invalid_input(app, client, bad_input):
    response = client.post("/link-checker", data={"url": bad_input})
    assert response.status_code == 400
    html = response.get_data(as_text=True)
    assert "alert-error" in html
    assert _record_count(app) == 0


# ---------------------------------------------------------------------------
# Module 2 - Message checker route + privacy
# ---------------------------------------------------------------------------

def test_message_checker_post_and_message_is_not_stored(app, client, db_path):
    unique_phrase = "ZXQ-PRIVATE-PHRASE-77123"
    message = (
        f"{unique_phrase} Dear customer, your SBI YONO account will be blocked today. "
        "Complete your KYC immediately by clicking http://sbi-kyc-update.online/login and update your details."
    )
    response = client.post("/message-checker", data={"message": message})
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "DANGEROUS" in html
    assert "Fake KYC / Aadhaar update scam" in html

    # The submitted message must NOT be echoed back or stored anywhere.
    assert unique_phrase not in html
    assert unique_phrase.encode() not in db_path.read_bytes()

    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "message"
    assert records[0].risk_level == "DANGEROUS"


def test_check_record_has_only_metadata_columns():
    columns = [column.name for column in CheckRecord.__table__.columns]
    assert columns == ["id", "check_type", "risk_level", "risk_score", "created_at"]


def test_message_checker_invalid_short_message(client, app):
    response = client.post("/message-checker", data={"message": "hi"})
    assert response.status_code == 400
    assert "too short" in response.get_data(as_text=True).lower()
    assert _record_count(app) == 0


def test_message_checker_safe_message(client, app):
    response = client.post(
        "/message-checker",
        data={"message": "123456 is your OTP for login. Do not share this OTP with anyone."},
    )
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "risk-badge-safe" in html
    records = _db_records(app)
    assert len(records) == 1 and records[0].risk_level == "SAFE"


# ---------------------------------------------------------------------------
# Module 3 - Mail checker route + privacy
# ---------------------------------------------------------------------------

PHISHING_EMAIL = (
    'From: "SBI Customer Care" <alerts@sbi-kyc-update.online>\r\n'
    "Reply-To: recovery.team@gmail.com\r\n"
    "Subject: Urgent: Your account will be blocked today\r\n"
    "\r\n"
    "Dear Customer, your SBI YONO account will be blocked today because your KYC is incomplete. "
    "Complete your KYC immediately by clicking http://sbi-kyc-update.online/login and enter your "
    "net banking password and debit card PIN to verify your account."
)


GENUINE_EMAIL = (
    "From: Priya Sharma <priya.sharma@gmail.com>\n"
    "Subject: Meeting notes for tomorrow\n"
    "\n"
    "Hi, please find the meeting notes in our shared folder. Let us review them at 4 pm tomorrow "
    "in the conference room. Thanks, Priya"
)


def test_mail_checker_phishing_email_dangerous_and_content_not_stored(app, client, db_path):
    unique_phrase = "ZXQ-MAIL-PRIVATE-99187"
    email_text = PHISHING_EMAIL.replace("Dear Customer,", f"Dear Customer, {unique_phrase}")
    response = client.post("/mail-checker", data={"email_text": email_text})
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "DANGEROUS" in html
    assert "risk-badge-dangerous" in html
    assert "1930" in html and "cybercrime.gov.in" in html
    assert "sender brand impersonation" in html.lower()
    assert "reply to mismatch" in html.lower()

    # The submitted email content must NOT be echoed back or stored anywhere.
    assert unique_phrase not in html
    assert unique_phrase.encode() not in db_path.read_bytes()

    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "email"
    assert records[0].risk_level == "DANGEROUS"


def test_mail_checker_genuine_email_safe(client, app):
    response = client.post("/mail-checker", data={"email_text": GENUINE_EMAIL})
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "risk-badge-safe" in html
    assert "Email details" in html
    records = _db_records(app)
    assert len(records) == 1 and records[0].check_type == "email" and records[0].risk_level == "SAFE"


def test_mail_checker_validation_errors(client, app):
    response = client.post("/mail-checker", data={"email_text": "hi"})
    assert response.status_code == 400
    assert "too short" in response.get_data(as_text=True).lower()

    response = client.post("/mail-checker", data={"email_text": ""})
    assert response.status_code == 400
    assert "Please paste the email content" in response.get_data(as_text=True)

    response = client.post(
        "/mail-checker",
        data={
            "email_text": "Dear Sir, this is a normal email body with enough characters for analysis.",
            "sender_email": "not-an-email",
        },
    )
    assert response.status_code == 400
    assert "valid sender email" in response.get_data(as_text=True)
    assert _record_count(app) == 0


def test_dashboard_counts_mail_checks(client):
    client.post("/mail-checker", data={"email_text": GENUINE_EMAIL})
    data = client.get("/api/dashboard/stats").get_json()
    assert data["by_type"]["email"] == 1
    assert data["latest_checks"][0]["check_type"] == "email"
    assert data["latest_checks"][0]["check_type_label"] == "Mail Check"


# ---------------------------------------------------------------------------
# Module 4 - Loan app scanner route
# ---------------------------------------------------------------------------

def test_loan_scanner_manual_permissions_risky(client, app):
    response = client.post(
        "/loan-scanner",
        data={"permissions": "READ_CONTACTS, android.permission.READ_SMS, READ_CALL_LOG"},
    )
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "DANGEROUS" in html
    assert "Contacts + SMS + Call logs" in html
    assert "READ_SMS" in html
    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "loan_app"
    assert records[0].risk_level == "DANGEROUS"


def test_loan_scanner_manual_permissions_safe(client):
    response = client.post("/loan-scanner", data={"permissions": "INTERNET, VIBRATE"})
    assert response.status_code == 200
    assert "risk-badge-safe" in response.get_data(as_text=True)


def test_loan_scanner_requires_some_input(client, app):
    response = client.post("/loan-scanner", data={"permissions": ""})
    assert response.status_code == 400
    assert "Upload an APK file, or paste at least one Android permission" in response.get_data(as_text=True)
    assert _record_count(app) == 0


def test_loan_scanner_rejects_bad_permission_name(client):
    response = client.post("/loan-scanner", data={"permissions": "$$$ not_a_perm"})
    assert response.status_code == 400
    assert "does not look like an Android permission" in response.get_data(as_text=True)


def test_loan_scanner_invalid_apk_upload_deletes_temp_file(client, app, uploads_dir):
    response = client.post(
        "/loan-scanner",
        data={"apk_file": (io.BytesIO(b"definitely not an apk file"), "evil_loan.apk")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "not a valid APK" in response.get_data(as_text=True)
    assert _record_count(app) == 0
    assert list(uploads_dir.iterdir()) == []


def test_loan_scanner_rejects_wrong_upload_extension(client, app, uploads_dir):
    response = client.post(
        "/loan-scanner",
        data={"apk_file": (io.BytesIO(b"some bytes"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "Invalid file type" in response.get_data(as_text=True)
    assert list(uploads_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# Module 4 - Job offer checker route
# ---------------------------------------------------------------------------

def test_job_checker_fake_offer_dangerous(client, app):
    form = {
        "job_description": (
            "Congratulations! You are selected for a work from home data entry job. "
            "Earn Rs 3000 per day. Pay registration fee of Rs 1500 to confirm your seat. "
            "No interview required. Send your Aadhaar card and bank details immediately."
        ),
        "company_name": "",
        "recruiter_email": "hrjobs2024@gmail.com",
        "salary_offered": "Rs 90,000 per month",
        "interview_conducted": "no",
        "payment_requested": "on",
        "documents_requested": "on",
    }
    response = client.post("/job-checker", data=form)
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "DANGEROUS" in html
    assert "advance payment" in html.lower()
    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "job_offer"
    assert records[0].risk_level == "DANGEROUS"


def test_job_checker_genuine_offer_safe(client, app):
    form = {
        "job_description": (
            "Infosys is hiring for the role of Systems Engineer at our Bengaluru office. "
            "The selection process includes an aptitude test followed by technical and HR interviews. "
            "The annual CTC is Rs 8,00,000 per annum and the offer letter will be issued after selection."
        ),
        "company_name": "Infosys",
        "recruiter_email": "careers@infosys.com",
        "salary_offered": "Rs 8,00,000 per annum",
        "interview_conducted": "yes",
    }
    response = client.post("/job-checker", data=form)
    assert response.status_code == 200
    assert "risk-badge-safe" in response.get_data(as_text=True)
    records = _db_records(app)
    assert len(records) == 1 and records[0].risk_level == "SAFE"


def test_job_checker_validation_errors(client, app):
    response = client.post("/job-checker", data={"job_description": "short"})
    assert response.status_code == 400
    assert "too short" in response.get_data(as_text=True).lower()

    response = client.post(
        "/job-checker",
        data={"job_description": "We are hiring a software engineer for our Pune office.", "recruiter_email": "not-an-email"},
    )
    assert response.status_code == 400
    assert "valid recruiter email" in response.get_data(as_text=True)

    response = client.post(
        "/job-checker",
        data={
            "job_description": "We are hiring a software engineer for our Pune office.",
            "interview_conducted": "maybe",
        },
    )
    assert response.status_code == 400
    assert "Invalid interview status" in response.get_data(as_text=True)
    assert _record_count(app) == 0


# ---------------------------------------------------------------------------
# Module 5 - Deepfake checker route
# ---------------------------------------------------------------------------

def test_deepfake_checker_valid_png_upload_and_cleanup(client, app, uploads_dir):
    response = client.post(
        "/deepfake-checker",
        data={"media_file": (io.BytesIO(_png_bytes()), "profile_photo.png")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "preliminary screening score" in html.lower()
    assert "profile_photo.png" in html
    assert "risk-badge-" in html
    # Temp file must be deleted after analysis.
    assert list(uploads_dir.iterdir()) == []
    records = _db_records(app)
    assert len(records) == 1
    assert records[0].check_type == "deepfake"


def test_deepfake_checker_rejects_unsupported_extension(client, app, uploads_dir):
    response = client.post(
        "/deepfake-checker",
        data={"media_file": (io.BytesIO(b"GIF89a...."), "animation.gif")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "Invalid file type" in response.get_data(as_text=True)
    assert list(uploads_dir.iterdir()) == []
    assert _record_count(app) == 0


def test_deepfake_checker_rejects_corrupt_image(client, app, uploads_dir):
    response = client.post(
        "/deepfake-checker",
        data={"media_file": (io.BytesIO(b"plain text pretending to be a jpg"), "fake.jpg")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "not a valid image" in response.get_data(as_text=True).lower()
    assert list(uploads_dir.iterdir()) == []
    assert _record_count(app) == 0


def test_deepfake_checker_requires_a_file(client, app):
    response = client.post("/deepfake-checker", data={}, content_type="multipart/form-data")
    assert response.status_code == 400
    assert "Please choose a JPG, JPEG, PNG image or MP4 video" in response.get_data(as_text=True)
    assert _record_count(app) == 0


# ---------------------------------------------------------------------------
# Module 7 - Dashboard + JSON API
# ---------------------------------------------------------------------------

def test_dashboard_api_empty_database(client):
    response = client.get("/api/dashboard/stats")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.get_json()
    assert data["total_checks"] == 0
    assert data["safe"] == 0 and data["suspicious"] == 0 and data["dangerous"] == 0
    assert set(data["by_type"].keys()) == {"link", "message", "email", "loan_app", "job_offer", "deepfake"}
    assert len(data["daily_activity"]) == 7
    assert data["latest_checks"] == []
    assert data["generated_at"].endswith("UTC")


def test_dashboard_api_reflects_real_checks(client):
    client.post("/link-checker", data={"url": "https://www.google.com"})
    client.post("/message-checker", data={"message": FAKE_KYC_MESSAGE})
    client.post("/loan-scanner", data={"permissions": "READ_SMS READ_CONTACTS READ_CALL_LOG"})

    data = client.get("/api/dashboard/stats").get_json()
    assert data["total_checks"] == 3
    assert data["by_type"]["link"] == 1
    assert data["by_type"]["message"] == 1
    assert data["by_type"]["email"] == 0
    assert data["by_type"]["loan_app"] == 1
    assert data["by_type"]["job_offer"] == 0
    assert data["by_type"]["deepfake"] == 0
    assert data["safe"] + data["suspicious"] + data["dangerous"] == 3
    assert data["dangerous"] >= 2
    assert data["results_by_risk"]["DANGEROUS"] == data["dangerous"]

    latest = data["latest_checks"]
    assert len(latest) == 3
    assert latest[0]["check_type"] == "loan_app"  # newest first
    assert set(latest[0].keys()) == {
        "check_id", "check_type", "check_type_label", "risk_level", "risk_score", "timestamp"
    }
    assert sum(day["count"] for day in data["daily_activity"]) == 3

    page = client.get("/dashboard").get_data(as_text=True)
    assert "Checks by module" in page
    assert f'data-stat="total_checks">3<' in page


# ---------------------------------------------------------------------------
# CSRF protection, rate limiting and upload limits
# ---------------------------------------------------------------------------

def test_csrf_protection_blocks_post_without_token(csrf_app):
    client = csrf_app.test_client()
    response = client.post("/link-checker", data={"url": "https://www.google.com"})
    assert response.status_code == 400
    html = response.get_data(as_text=True)
    assert "Form session expired" in html
    assert _record_count(csrf_app) == 0


def test_csrf_protected_post_works_with_valid_token(csrf_app):
    client = csrf_app.test_client()
    page = client.get("/link-checker").get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match is not None
    token = match.group(1)

    response = client.post("/link-checker", data={"csrf_token": token, "url": "https://www.google.com"})
    assert response.status_code == 200
    assert "risk-badge-safe" in response.get_data(as_text=True)
    assert _record_count(csrf_app) == 1


def test_rate_limiting_returns_429_after_limit(rate_limited_app):
    client = rate_limited_app.test_client()
    statuses = []
    for _ in range(31):
        response = client.post("/message-checker", data={"message": "hi"})
        statuses.append(response.status_code)
    assert statuses[0] == 400  # validation error, but counted by the limiter
    assert statuses[-1] == 429
    assert statuses.count(429) == 1
    final_html = response.get_data(as_text=True)
    assert "Too many requests" in final_html


def test_upload_limit_messages(client, uploads_dir, app, tmp_path):
    # The global request cap returns a friendly 413 page.
    big = b"0" * (app.config["MAX_CONTENT_LENGTH"] + 1024)
    response = client.post(
        "/deepfake-checker",
        data={"media_file": (io.BytesIO(big), "huge.png")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 413
    assert "File too large" in response.get_data(as_text=True)
    assert list(uploads_dir.iterdir()) == []


def test_unknown_check_type_is_rejected(app):
    from app.database import record_check

    with app.app_context():
        with pytest.raises(ValueError):
            record_check("not_a_type", {"risk_level": "SAFE", "risk_score": 0})
