"""
ScamShield Flask application factory.

Creates the Flask app, connects SQLite, enables CSRF protection, rate limiting
and security headers, registers routes and error handlers.
"""
from __future__ import annotations

import hmac
import os
import secrets
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, abort, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from app.database import db, init_db

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    default_limits=[],
)

# Content-Security-Policy: scripts from this site, the official Chart.js CDN,
# and Vercel Analytics. A single inline script is used for Vercel Analytics
# initialization (window.va function stub).
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def _env_flag(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable (1/true/yes/on)."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    """Read a non-negative integer environment variable, falling back to default."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def _is_production() -> bool:
    """True when running as a deployed service (Render or APP_ENV=production)."""
    return os.environ.get("APP_ENV", "").strip().lower() == "production" or _env_flag("RENDER")


def _parse_public_origin(raw: str) -> tuple[str, str] | None:
    """Validate PUBLIC_ORIGIN and return (scheme, host[:port]) or None."""
    value = (raw or "").strip()
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise RuntimeError("PUBLIC_ORIGIN is not a valid URL.") from exc
    if parsed.scheme not in {"http", "https"}:
        raise RuntimeError("PUBLIC_ORIGIN must use http:// or https://.")
    if not hostname:
        raise RuntimeError("PUBLIC_ORIGIN must include a hostname.")
    if parsed.username or parsed.password:
        raise RuntimeError("PUBLIC_ORIGIN must not include credentials.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise RuntimeError("PUBLIC_ORIGIN must be an origin without a path, query or fragment.")
    host = hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if parsed.scheme == "https" else 80
    if port is not None and port != default_port:
        host = f"{host}:{port}"
    return parsed.scheme, host


class _PublicOriginMiddleware:
    """Pin the WSGI host and scheme to the configured public origin.

    Flask-WTF's HTTPS CSRF check compares the browser Referer with
    ``https://{request.host}/``. Behind the Vercel -> Render proxy, Render
    delivers ``Host: *.onrender.com`` while the browser sends the Vercel
    origin as Referer, so the request must be canonicalised before Flask
    parses it. This wrapper runs after ProxyFix so forwarded headers cannot
    override the configured public origin.
    """

    def __init__(self, wsgi_app, scheme: str, host: str):
        self.wsgi_app = wsgi_app
        self.scheme = scheme
        self.host = host

    def __call__(self, environ, start_response):
        environ["HTTP_HOST"] = self.host
        environ["wsgi.url_scheme"] = self.scheme
        environ["SERVER_NAME"] = self.host
        if ":" in self.host and not self.host.endswith("]"):
            environ["SERVER_NAME"], environ["SERVER_PORT"] = self.host.rsplit(":", 1)
        else:
            environ["SERVER_PORT"] = "443" if self.scheme == "https" else "80"
        return self.wsgi_app(environ, start_response)


def create_app(config: dict | None = None) -> Flask:
    """Application factory used by run.py and by the tests."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    database_dir = BASE_DIR / "database"
    uploads_dir = BASE_DIR / "uploads"
    database_dir.mkdir(parents=True, exist_ok=True)
    uploads_dir.mkdir(parents=True, exist_ok=True)

    secret_from_config = bool(config and config.get("SECRET_KEY"))
    if secret_from_config:
        secret_key = config["SECRET_KEY"]
    else:
        secret_key = (os.environ.get("SECRET_KEY") or "").strip()
        if _is_production():
            # On Render the secret must come from Render environment variables.
            # Never fall back to a random key in production: a new key on every
            # restart would invalidate sessions and CSRF tokens unpredictably.
            if not secret_key:
                raise RuntimeError(
                    "SECRET_KEY environment variable is required in production."
                )
            if len(secret_key) < 32 or secret_key == "replace-with-a-long-random-secret-key":
                raise RuntimeError(
                    "SECRET_KEY must be a long random value (at least 32 characters) in production."
                )
        if not secret_key:
            # Local development fallback so the app still starts if .env is missing.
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
        # Keep the strict HTTPS Referer check for CSRF-protected forms.
        WTF_CSRF_SSL_STRICT=True,
        # Reverse proxy support is OFF locally. On Render set TRUST_PROXY=1 so
        # X-Forwarded-* headers from Vercel/Render are trusted for scheme, host
        # and client IP. Hop counts are configurable via PROXY_FIX_* variables.
        # Evidence for the default chain (browser -> Vercel -> Render):
        #   - Vercel overwrites X-Forwarded-For with the single visitor IP.
        #   - Render keeps that header and appends the connecting hop.
        # So X-Forwarded-For reaches Flask with 2 entries (x_for=2). Confirm on
        # the deployed service with /healthz before relying on it.
        TRUST_PROXY=_env_flag("TRUST_PROXY"),
        PROXY_FIX_X_FOR=_env_int("PROXY_FIX_X_FOR", 2),
        PROXY_FIX_X_PROTO=_env_int("PROXY_FIX_X_PROTO", 1),
        PROXY_FIX_X_HOST=_env_int("PROXY_FIX_X_HOST", 1),
        PROXY_FIX_X_PORT=_env_int("PROXY_FIX_X_PORT", 0),
        PROXY_FIX_X_PREFIX=_env_int("PROXY_FIX_X_PREFIX", 0),
        # Shared proxy secret that Vercel attaches to every proxied request
        # (x-origin-secret header). When set, requests that do not come through
        # Vercel are rejected, so client-supplied X-Forwarded-* headers can
        # never reach ProxyFix. Not needed for local development.
        ORIGIN_SECRET=(os.environ.get("ORIGIN_SECRET") or "").strip(),
        # Canonical public origin (for example https://scamshield-secure.vercel.app).
        # When set, request.host/scheme are pinned to this origin before CSRF
        # validation, so HTML forms work even when Render's Host header differs.
        PUBLIC_ORIGIN=(os.environ.get("PUBLIC_ORIGIN") or "").strip(),
        RATELIMIT_ENABLED=True,
        RATELIMIT_STORAGE_URI="memory://",
        RATELIMIT_HEADERS_ENABLED=True,
    )
    if config:
        app.config.update(config)

    origin_secret = str(app.config.get("ORIGIN_SECRET") or "").strip()
    app.config["ORIGIN_SECRET"] = origin_secret
    public_origin = _parse_public_origin(str(app.config.get("PUBLIC_ORIGIN") or ""))
    if public_origin is not None:
        public_scheme, public_host = public_origin
        app.config["PUBLIC_ORIGIN"] = f"{public_scheme}://{public_host}"
    else:
        public_scheme = public_host = ""
        app.config["PUBLIC_ORIGIN"] = ""
    if _is_production() and app.config.get("TRUST_PROXY") and not origin_secret:
        # Never trust forwarded headers on a publicly reachable origin: without
        # the Vercel-injected secret, direct requests could spoof them.
        raise RuntimeError(
            "ORIGIN_SECRET environment variable is required when TRUST_PROXY is enabled in production."
        )

    if origin_secret:
        @app.before_request
        def require_vercel_origin():
            # /healthz stays open so Render's health check (which does not send
            # the secret) works; it returns diagnostics only, no private data.
            if request.endpoint == "main.healthz":
                return None
            supplied = request.headers.get("X-Origin-Secret", "")
            if not hmac.compare_digest(supplied.encode("utf-8"), origin_secret.encode("utf-8")):
                abort(403)
            return None

    if public_host:
        # Inner wrapper: canonicalise after ProxyFix has processed forwarded
        # headers, before Flask creates the request and before CSRF runs.
        app.wsgi_app = _PublicOriginMiddleware(app.wsgi_app, public_scheme, public_host)

    if app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=max(0, int(app.config["PROXY_FIX_X_FOR"])),
            x_proto=max(0, int(app.config["PROXY_FIX_X_PROTO"])),
            x_host=max(0, int(app.config["PROXY_FIX_X_HOST"])),
            x_port=max(0, int(app.config["PROXY_FIX_X_PORT"])),
            x_prefix=max(0, int(app.config["PROXY_FIX_X_PREFIX"])),
        )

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
        # Pages contain fresh CSRF tokens and private analysis results, so they
        # must never be cached by a browser or by a reverse-proxy CDN (Vercel).
        if request.endpoint != "static" and response.mimetype in ("text/html", "application/json"):
            response.headers.setdefault("Cache-Control", "no-store")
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
