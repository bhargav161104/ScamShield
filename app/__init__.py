"""
ScamShield Flask application factory.

Creates the Flask app, connects SQLite, enables CSRF protection, rate limiting
and security headers, registers routes and error handlers.
"""
from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException

from app.database import db, init_db

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    default_limits=[],
)

# Content-Security-Policy: scripts only from this site and the official
# Chart.js CDN; no inline scripts or styles are used in the templates.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def create_app(config: dict | None = None) -> Flask:
    """Application factory used by run.py and by the tests."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    database_dir = BASE_DIR / "database"
    uploads_dir = BASE_DIR / "uploads"
    database_dir.mkdir(parents=True, exist_ok=True)
    uploads_dir.mkdir(parents=True, exist_ok=True)

    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        # Fallback so the app still starts locally if .env is missing.
        secret_key = secrets.token_hex(32)

    app.config.update(
        SECRET_KEY=secret_key,
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{(database_dir / 'scamshield.db').as_posix()}",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        # Global upload cap (video max is 25 MB, APK max 25 MB, image max 10 MB).
        MAX_CONTENT_LENGTH=40 * 1024 * 1024,
        UPLOAD_FOLDER=str(uploads_dir),
        # Secure session cookie settings.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
        # Flask-WTF expects the CSRF token lifetime in seconds.
        WTF_CSRF_TIME_LIMIT=2 * 60 * 60,
        RATELIMIT_ENABLED=True,
        RATELIMIT_STORAGE_URI="memory://",
        RATELIMIT_HEADERS_ENABLED=True,
    )
    if config:
        app.config.update(config)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from app.routes import main_bp

    app.register_blueprint(main_bp)

    init_db(app)

    @app.context_processor
    def inject_globals():
        return {
            "helpline_number": "1930",
            "complaint_website": "https://cybercrime.gov.in/",
            "current_year": 2026,
        }

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return _render_error(
            400,
            "Form session expired",
            "Your form session was missing or expired. Please go back, refresh the page and try again.",
        )

    @app.errorhandler(413)
    @app.errorhandler(400)
    def handle_bad_request(error):
        if getattr(error, "code", None) == 413 or request.content_length and request.content_length > app.config["MAX_CONTENT_LENGTH"]:
            status, title, message = (
                413,
                "File too large",
                "The uploaded file is too large. Maximum upload size is 40 MB (images 10 MB, videos and APKs 25 MB).",
            )
        else:
            status, title, message = (
                400,
                "Bad request",
                "The request could not be processed. Please check your input and try again.",
            )
        return _render_error(status, title, message)

    @app.errorhandler(404)
    def handle_not_found(error):
        return _render_error(404, "Page not found", "The page you are looking for does not exist.")

    @app.errorhandler(429)
    def handle_rate_limit(error):
        return _render_error(
            429,
            "Too many requests",
            "You have made too many requests in a short time. Please wait a minute and try again.",
        )

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        if isinstance(error, HTTPException):
            return _render_error(
                error.code or 500,
                "Request error",
                "The request could not be processed. Please go back and try again.",
            )
        # Log the technical error on the server only (never sent to the user).
        app.logger.exception("Unexpected server error")
        return _render_error(
            500,
            "Something went wrong",
            "An unexpected error occurred on our side. Please try again in a moment.",
        )

    return app


def _render_error(status: int, title: str, message: str):
    """Render a friendly error page without exposing paths or tracebacks."""
    return render_template("error.html", status=status, title=title, message=message), status
