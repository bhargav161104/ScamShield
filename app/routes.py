"""
ScamShield routes (all pages + dashboard API).

Security notes:
  - All user text is validated before analysis.
  - Uploaded files are saved with random names inside uploads/ and ALWAYS
    deleted right after analysis (in a finally block).
  - Message text is never stored or logged.
  - Dashboard API returns real SQLite statistics; no fake numbers.
"""
from __future__ import annotations

import hmac
import os
import re
import uuid

from flask import Blueprint, current_app, jsonify, render_template, request

from app import _is_production, limiter
from app.database import get_dashboard_stats, record_check
from app.modules.deepfake_checker import (
    ALLOWED_IMAGE_EXTENSIONS,
    ALLOWED_VIDEO_EXTENSIONS,
    MAX_IMAGE_SIZE,
    MAX_VIDEO_SIZE,
    analyze_media,
)
from app.modules.job_checker import analyze_job_offer
from app.modules.link_checker import analyze_link
from app.modules.mail_checker import analyze_email
from app.modules.loan_scanner import MAX_APK_SIZE, analyze_apk, analyze_permissions
from app.modules.message_checker import analyze_message
from utils.validators import (
    parse_permissions_input,
    safe_extension,
    validate_email_input,
    validate_job_input,
    validate_message_input,
    validate_upload_metadata,
    validate_url_input,
)

main_bp = Blueprint("main", __name__)

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _file_size(file_storage) -> int:
    """Return the size of an uploaded FileStorage without loading it in memory."""
    stream = file_storage.stream
    current = stream.tell()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(current)
    return int(size)


def _save_temp_upload(file_storage, extension: str) -> str:
    """Save an uploaded file inside uploads/ with a random safe file name."""
    upload_dir = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(upload_dir, exist_ok=True)
    temp_name = f"{uuid.uuid4().hex}{extension}"
    temp_path = os.path.join(upload_dir, temp_name)
    file_storage.save(temp_path)
    return temp_path


def _safe_remove(path: str | None) -> None:
    if not path:
        return
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        current_app.logger.warning("Could not delete temporary upload file.")


# --------------------------------------------------------------------------
# Health / reverse-proxy verification endpoint
# --------------------------------------------------------------------------
@main_bp.route("/healthz")
def healthz():
    """Liveness probe; proxy diagnostics require the Vercel-injected secret."""
    payload = {"status": "ok", "service": "scamshield"}
    configured_secret = str(current_app.config.get("ORIGIN_SECRET") or "")
    supplied_secret = request.headers.get("X-Origin-Secret", "")
    has_valid_secret = bool(configured_secret) and hmac.compare_digest(
        supplied_secret.encode("utf-8"), configured_secret.encode("utf-8")
    )
    # Unauthenticated diagnostics are only for local development. On Render
    # (production) a direct request gets just status/service, so spoofed
    # X-Forwarded-* headers and query strings are never reflected back.
    if has_valid_secret or (not configured_secret and not _is_production()):
        raw_forwarded_for = request.headers.get("X-Forwarded-For", "")
        forwarded_for_entries = len(
            [part for part in raw_forwarded_for.split(",") if part.strip()]
        )
        payload.update(
            {
                "scheme": request.scheme,
                "host": request.host,
                "secure": request.is_secure,
                "client_ip": request.remote_addr,
                "proxy_trusted": bool(current_app.config.get("TRUST_PROXY")),
                "origin_locked": bool(configured_secret),
                "forwarded_for_entries": forwarded_for_entries,
                "query": request.query_string.decode("utf-8", "replace")[:200],
            }
        )
    response = jsonify(payload)
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------------------------------
# Static pages
# --------------------------------------------------------------------------
@main_bp.route("/")
def index():
    return render_template("index.html")


@main_bp.route("/about")
def about():
    return render_template("about.html")


# --------------------------------------------------------------------------
# MODULE 1 - Link Checker
# --------------------------------------------------------------------------
@main_bp.route("/link-checker", methods=["GET", "POST"])
@limiter.limit("30 per minute", methods=["POST"])
def link_checker():
    result = None
    errors: list[str] = []
    url_value = ""
    if request.method == "POST":
        url_value = (request.form.get("url") or "")[:3000]
        cleaned_url, error = validate_url_input(url_value)
        if error:
            errors.append(error)
        else:
            try:
                result = analyze_link(cleaned_url)
                record = record_check("link", result)
                result["check_id"] = record.id
                url_value = cleaned_url
            except Exception:
                current_app.logger.exception("Link check failed")
                errors.append("Something went wrong while analysing this link. Please try again.")
    status = 400 if errors else 200
    return render_template("link_checker.html", result=result, errors=errors, url_value=url_value), status


# --------------------------------------------------------------------------
# MODULE 2 - Message Checker
# --------------------------------------------------------------------------
@main_bp.route("/message-checker", methods=["GET", "POST"])
@limiter.limit("30 per minute", methods=["POST"])
def message_checker():
    result = None
    errors: list[str] = []
    message_value = ""
    if request.method == "POST":
        submitted = (request.form.get("message") or "")[:6000]
        cleaned_message, error = validate_message_input(submitted)
        if error:
            errors.append(error)
            message_value = submitted
        else:
            try:
                # The message is analysed in memory only. It is NOT stored or logged.
                result = analyze_message(cleaned_message)
                record = record_check("message", result)
                result["check_id"] = record.id
                message_value = ""  # cleared after analysis for privacy
            except Exception:
                current_app.logger.exception("Message check failed")
                errors.append("Something went wrong while analysing this message. Please try again.")
                message_value = submitted
    status = 400 if errors else 200
    return render_template("message_checker.html", result=result, errors=errors, message_value=message_value), status


# --------------------------------------------------------------------------
# MODULE 3 - Mail Checker
# --------------------------------------------------------------------------
@main_bp.route("/mail-checker", methods=["GET", "POST"])
@limiter.limit("30 per minute", methods=["POST"])
def mail_checker():
    result = None
    errors: list[str] = []
    email_value = ""
    sender_value = ""
    if request.method == "POST":
        submitted = (request.form.get("email_text") or "")[:10000]
        sender_value = (request.form.get("sender_email") or "")[:254].strip()
        cleaned_email, error = validate_email_input(submitted)
        if error:
            errors.append(error)
            email_value = submitted
        elif sender_value and not EMAIL_RE.match(sender_value):
            errors.append("Please enter a valid sender email address, or leave it blank.")
            email_value = submitted
        else:
            try:
                # The email is analysed in memory only. It is NOT stored or logged.
                result = analyze_email(cleaned_email, sender_value)
                record = record_check("email", result)
                result["check_id"] = record.id
                email_value = ""  # cleared after analysis for privacy
                sender_value = ""
            except Exception:
                current_app.logger.exception("Email check failed")
                errors.append("Something went wrong while analysing this email. Please try again.")
                email_value = submitted
    status = 400 if errors else 200
    return render_template(
        "mail_checker.html",
        result=result,
        errors=errors,
        email_value=email_value,
        sender_email_value=sender_value,
    ), status


# --------------------------------------------------------------------------
# MODULE 4 - Loan App Scanner
# --------------------------------------------------------------------------
@main_bp.route("/loan-scanner", methods=["GET", "POST"])
@limiter.limit("20 per minute", methods=["POST"])
def loan_scanner():
    result = None
    errors: list[str] = []
    permissions_value = ""
    if request.method == "POST":
        permissions_value = (request.form.get("permissions") or "")[:6000]
        uploaded_file = request.files.get("apk_file")
        temp_path = None

        if uploaded_file is not None and (uploaded_file.filename or "").strip():
            original_name = uploaded_file.filename
            file_size = _file_size(uploaded_file)
            error = validate_upload_metadata(
                original_name, file_size, {".apk"}, MAX_APK_SIZE, "APK file"
            )
            if error:
                errors.append(error)
            else:
                temp_path = _save_temp_upload(uploaded_file, ".apk")
                try:
                    result = analyze_apk(temp_path)
                    record = record_check("loan_app", result)
                    result["check_id"] = record.id
                except ValueError as value_error:
                    errors.append(str(value_error))
                except Exception:
                    current_app.logger.exception("APK analysis failed")
                    errors.append(
                        "Could not analyse this APK file. It may be corrupted, protected or not a real Android package."
                    )
                finally:
                    _safe_remove(temp_path)
        else:
            permissions, parse_error = parse_permissions_input(permissions_value)
            if parse_error:
                errors.append(parse_error)
            elif not permissions:
                errors.append("Upload an APK file, or paste at least one Android permission to scan.")
            else:
                try:
                    result = analyze_permissions(permissions, source="Manual permission list")
                    record = record_check("loan_app", result)
                    result["check_id"] = record.id
                except Exception:
                    current_app.logger.exception("Permission analysis failed")
                    errors.append("Something went wrong while analysing these permissions. Please try again.")

    status = 400 if errors else 200
    return render_template(
        "loan_scanner.html",
        result=result,
        errors=errors,
        permissions_value=permissions_value,
        max_apk_mb=int(MAX_APK_SIZE / (1024 * 1024)),
    ), status


# --------------------------------------------------------------------------
# MODULE 5 - Job Offer Checker
# --------------------------------------------------------------------------
@main_bp.route("/job-checker", methods=["GET", "POST"])
@limiter.limit("30 per minute", methods=["POST"])
def job_checker():
    result = None
    errors: list[str] = []
    form_values = {
        "job_description": "",
        "company_name": "",
        "recruiter_email": "",
        "salary_offered": "",
        "interview_conducted": "not_sure",
        "payment_requested": False,
        "documents_requested": False,
    }
    if request.method == "POST":
        form_values = {
            "job_description": (request.form.get("job_description") or "")[:6000],
            "company_name": (request.form.get("company_name") or "")[:150].strip(),
            "recruiter_email": (request.form.get("recruiter_email") or "")[:254].strip(),
            "salary_offered": (request.form.get("salary_offered") or "")[:100].strip(),
            "interview_conducted": request.form.get("interview_conducted") or "not_sure",
            "payment_requested": request.form.get("payment_requested") == "on",
            "documents_requested": request.form.get("documents_requested") == "on",
        }
        description, description_error = validate_job_input(form_values["job_description"])
        if description_error:
            errors.append(description_error)
        elif form_values["recruiter_email"] and not EMAIL_RE.match(form_values["recruiter_email"]):
            errors.append("Please enter a valid recruiter email address, or leave it blank.")
        elif form_values["interview_conducted"] not in ("yes", "no", "not_sure"):
            errors.append("Invalid interview status selected.")
        else:
            try:
                result = analyze_job_offer(
                    description=description,
                    company_name=form_values["company_name"],
                    recruiter_email=form_values["recruiter_email"],
                    salary_offered=form_values["salary_offered"],
                    payment_requested=form_values["payment_requested"],
                    interview_conducted=form_values["interview_conducted"],
                    documents_requested=form_values["documents_requested"],
                )
                record = record_check("job_offer", result)
                result["check_id"] = record.id
            except Exception:
                current_app.logger.exception("Job offer check failed")
                errors.append("Something went wrong while analysing this job offer. Please try again.")
    status = 400 if errors else 200
    return render_template(
        "job_checker.html", result=result, errors=errors, form_values=form_values
    ), status


# --------------------------------------------------------------------------
# MODULE 6 - Deepfake Checker
# --------------------------------------------------------------------------
@main_bp.route("/deepfake-checker", methods=["GET", "POST"])
@limiter.limit("20 per minute", methods=["POST"])
def deepfake_checker():
    result = None
    errors: list[str] = []
    uploaded_name = ""
    if request.method == "POST":
        uploaded_file = request.files.get("media_file")
        if uploaded_file is None or not (uploaded_file.filename or "").strip():
            errors.append("Please choose a JPG, JPEG, PNG image or MP4 video to upload.")
        else:
            original_name = os.path.basename(uploaded_file.filename)
            extension = safe_extension(original_name)
            if extension in ALLOWED_IMAGE_EXTENSIONS:
                allowed, max_bytes, label = ALLOWED_IMAGE_EXTENSIONS, MAX_IMAGE_SIZE, "Image file"
            elif extension in ALLOWED_VIDEO_EXTENSIONS:
                allowed, max_bytes, label = ALLOWED_VIDEO_EXTENSIONS, MAX_VIDEO_SIZE, "Video file"
            else:
                allowed, max_bytes, label = None, 0, "Media file"
                errors.append("Invalid file type. Only JPG, JPEG, PNG images and MP4 videos are supported.")

            if allowed:
                file_size = _file_size(uploaded_file)
                error = validate_upload_metadata(original_name, file_size, allowed, max_bytes, label)
                if error:
                    errors.append(error)
                else:
                    temp_path = _save_temp_upload(uploaded_file, extension)
                    try:
                        result = analyze_media(temp_path, original_name)
                        record = record_check("deepfake", result)
                        result["check_id"] = record.id
                        uploaded_name = original_name[:100]
                    except ValueError as value_error:
                        errors.append(str(value_error))
                    except Exception:
                        current_app.logger.exception("Media analysis failed")
                        errors.append("Could not analyse this file. It may be damaged or in an unsupported format.")
                    finally:
                        _safe_remove(temp_path)

    status = 400 if errors else 200
    return render_template(
        "deepfake_checker.html",
        result=result,
        errors=errors,
        uploaded_name=uploaded_name,
        max_image_mb=int(MAX_IMAGE_SIZE / (1024 * 1024)),
        max_video_mb=int(MAX_VIDEO_SIZE / (1024 * 1024)),
    ), status


# --------------------------------------------------------------------------
# MODULE 7 - Live Cybersecurity Dashboard
# --------------------------------------------------------------------------
@main_bp.route("/dashboard")
def dashboard():
    stats = get_dashboard_stats()
    return render_template("dashboard.html", stats=stats)


@main_bp.route("/api/dashboard/stats")
def dashboard_stats_api():
    """JSON stats polled by the dashboard every 5 seconds (no caching)."""
    response = jsonify(get_dashboard_stats())
    response.headers["Cache-Control"] = "no-store"
    return response
