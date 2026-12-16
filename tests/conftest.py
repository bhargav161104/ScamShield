"""Shared pytest fixtures for ScamShield tests.

Each test gets its own temporary SQLite database and uploads folder so the
real database/scamshield.db and uploads/ directory are never touched.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from app.database import db  # noqa: E402


def _make_app(tmp_path: Path, extra_config: dict | None = None):
    db_path = tmp_path / "test_scamshield.db"
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path.as_posix()}",
        "UPLOAD_FOLDER": str(uploads_dir),
        "SECRET_KEY": "test-secret-key-for-scamshield",
    }
    if extra_config:
        config.update(extra_config)
    return create_app(config)


@pytest.fixture()
def app(tmp_path):
    application = _make_app(tmp_path)
    yield application
    with application.app_context():
        db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def uploads_dir(app):
    return Path(app.config["UPLOAD_FOLDER"])


@pytest.fixture()
def db_path(app):
    return Path(app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", ""))


@pytest.fixture()
def csrf_app(tmp_path):
    """App with CSRF protection enabled (default) to test the CSRF flow."""
    application = _make_app(tmp_path, {"WTF_CSRF_ENABLED": True})
    yield application
    with application.app_context():
        db.session.remove()


@pytest.fixture()
def rate_limited_app(tmp_path):
    """App with rate limiting enabled to test the 429 response."""
    application = _make_app(tmp_path, {"RATELIMIT_ENABLED": True})
    yield application
    with application.app_context():
        db.session.remove()
