"""Tests for the Vercel -> Render reverse-proxy deployment setup.

Covers ProxyFix header handling (off locally, on in production), production
SECRET_KEY enforcement, cache headers, the /healthz diagnostics endpoint,
CSRF + uploads through the proxy, and the frontend/vercel.json rewrite.
"""
from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
from PIL import Image

from app import create_app
from app.database import db

ROOT = Path(__file__).resolve().parent.parent
VERCEL_HOST = "scamshield-secure.vercel.app"
RENDER_HOST = "scamshield-nysa.onrender.com"
RENDER_ORIGIN = f"https://{RENDER_HOST}"
ORIGIN_SECRET_VALUE = "c" * 64
PROXY_HEADERS = {
    # Vercel overwrites X-Forwarded-For with the visitor IP, then Render appends
    # its own hop, so the app receives two entries (2 trusted hops).
    "X-Forwarded-For": "203.0.113.9, 10.0.0.5",
    "X-Forwarded-Proto": "https",
    "X-Forwarded-Host": VERCEL_HOST,
}


def _make_app(tmp_path: Path, extra_config: dict | None = None, include_secret: bool = True):
    db_path = tmp_path / "test_scamshield.db"
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path.as_posix()}",
        "UPLOAD_FOLDER": str(uploads_dir),
    }
    if include_secret:
        config["SECRET_KEY"] = "test-secret-key-for-scamshield"
    if extra_config:
        config.update(extra_config)
    return create_app(config)


def _dispose(application) -> None:
    with application.app_context():
        db.session.remove()


def _png_bytes(width: int = 160, height: int = 120) -> bytes:
    image = Image.new("RGB", (width, height), color=(70, 110, 160))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# ProxyFix behaviour
# ---------------------------------------------------------------------------

def test_proxy_headers_are_ignored_locally_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("TRUST_PROXY", raising=False)
    application = _make_app(tmp_path)
    response = application.test_client().get("/healthz", headers=PROXY_HEADERS)
    data = response.get_json()
    assert data["proxy_trusted"] is False
    assert data["scheme"] == "http"
    assert data["secure"] is False
    assert data["host"].startswith("localhost")
    assert data["client_ip"] == "127.0.0.1"
    _dispose(application)


def test_trust_proxy_restores_vercel_https_host_and_client_ip(tmp_path):
    application = _make_app(tmp_path, {"TRUST_PROXY": True})
    data = application.test_client().get("/healthz", headers=PROXY_HEADERS).get_json()
    assert data["proxy_trusted"] is True
    assert data["scheme"] == "https"
    assert data["secure"] is True
    assert data["host"] == VERCEL_HOST
    # Two trusted hops from the right: skip Render's hop, land on the visitor IP.
    assert data["client_ip"] == "203.0.113.9"
    _dispose(application)


def test_proxy_fix_ignores_forwarded_for_when_chain_is_shorter(tmp_path):
    application = _make_app(tmp_path, {"TRUST_PROXY": True})
    data = application.test_client().get(
        "/healthz", headers={"X-Forwarded-For": "203.0.113.9"}
    ).get_json()
    # Fewer entries than trusted hops -> ProxyFix leaves REMOTE_ADDR untouched.
    assert data["client_ip"] == "127.0.0.1"
    _dispose(application)


def test_proxy_fix_hops_are_configurable_with_env(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUST_PROXY", "1")
    monkeypatch.setenv("PROXY_FIX_X_FOR", "1")
    monkeypatch.setenv("PROXY_FIX_X_PROTO", "1")
    monkeypatch.setenv("PROXY_FIX_X_HOST", "1")
    application = _make_app(tmp_path)
    assert application.config["TRUST_PROXY"] is True
    assert application.config["PROXY_FIX_X_FOR"] == 1
    data = application.test_client().get(
        "/healthz",
        headers={
            "X-Forwarded-For": "198.51.100.4",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": VERCEL_HOST,
        },
    ).get_json()
    assert data["client_ip"] == "198.51.100.4"
    assert data["host"] == VERCEL_HOST
    _dispose(application)


def test_public_origin_fixes_csrf_when_render_host_differs_and_proxyfix_off(tmp_path):
    # Reproduces the deployed failure: Render's Host header is *.onrender.com,
    # the browser posts from the Vercel origin, and ProxyFix is not enabled.
    # Without PUBLIC_ORIGIN Flask-WTF sees request.host=onrender.com and rejects
    # every POST with 400 "Form session expired".
    application = _make_app(
        tmp_path,
        {"WTF_CSRF_ENABLED": True, "PUBLIC_ORIGIN": f"https://{VERCEL_HOST}"},
    )
    client = application.test_client()
    base_url = f"https://{RENDER_HOST}"
    proxy_headers = {
        "X-Forwarded-Host": VERCEL_HOST,
        "X-Forwarded-Proto": "https",
    }
    page = client.get(
        "/link-checker", base_url=base_url, headers=proxy_headers
    ).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

    good = client.post(
        "/link-checker",
        base_url=base_url,
        data={"csrf_token": token, "url": "https://www.google.com"},
        headers={**proxy_headers, "Referer": f"https://{VERCEL_HOST}/link-checker"},
    )
    assert good.status_code == 200
    assert "risk-badge-safe" in good.get_data(as_text=True)

    bad = client.post(
        "/link-checker",
        base_url=base_url,
        data={"csrf_token": token, "url": "https://www.google.com"},
        headers={**proxy_headers, "Referer": "https://evil.example/link-checker"},
    )
    assert bad.status_code == 400
    assert "Form session expired" in bad.get_data(as_text=True)
    _dispose(application)


def test_public_origin_pins_host_and_https_scheme_without_proxyfix(tmp_path):
    application = _make_app(
        tmp_path, {"PUBLIC_ORIGIN": f"https://{VERCEL_HOST}/"}
    )
    assert application.config["PUBLIC_ORIGIN"] == f"https://{VERCEL_HOST}"
    data = application.test_client().get(
        "/healthz", headers={"Host": RENDER_HOST}
    ).get_json()
    assert data["scheme"] == "https"
    assert data["host"] == VERCEL_HOST
    assert data["secure"] is True
    assert data["proxy_trusted"] is False
    _dispose(application)


def test_public_origin_overrides_spoofed_forwarded_host_after_proxyfix(tmp_path):
    application = _make_app(
        tmp_path,
        {
            "TRUST_PROXY": True,
            "ORIGIN_SECRET": ORIGIN_SECRET_VALUE,
            "PUBLIC_ORIGIN": f"https://{VERCEL_HOST}",
        },
    )
    data = application.test_client().get(
        "/healthz",
        headers={
            "X-Origin-Secret": ORIGIN_SECRET_VALUE,
            "X-Forwarded-For": "203.0.113.9, 10.0.0.5",
            "X-Forwarded-Proto": "http",
            "X-Forwarded-Host": "evil.example",
        },
    ).get_json()
    assert data["host"] == VERCEL_HOST
    assert data["scheme"] == "https"
    assert data["secure"] is True
    assert data["client_ip"] == "203.0.113.9"
    _dispose(application)


@pytest.mark.parametrize(
    "bad_origin",
    [
        "scamshield-secure.vercel.app",
        "ftp://scamshield-secure.vercel.app",
        "https://user:pass@scamshield-secure.vercel.app",
        "https://scamshield-secure.vercel.app/path",
        "https://scamshield-secure.vercel.app?probe=1",
        "https://scamshield-secure.vercel.app#fragment",
        "https://scamshield-secure.vercel.app:notaport",
    ],
)
def test_invalid_public_origin_is_rejected(tmp_path, bad_origin):
    with pytest.raises(RuntimeError, match="PUBLIC_ORIGIN"):
        _make_app(tmp_path, {"PUBLIC_ORIGIN": bad_origin})


# ---------------------------------------------------------------------------
# Origin lock: only requests forwarded by Vercel may reach Flask
# ---------------------------------------------------------------------------

def test_origin_secret_blocks_direct_requests_and_allows_vercel_proxy(tmp_path):
    application = _make_app(
        tmp_path, {"TRUST_PROXY": True, "ORIGIN_SECRET": ORIGIN_SECRET_VALUE}
    )
    client = application.test_client()
    assert client.get("/").status_code == 403
    assert client.get("/static/css/style.css").status_code == 403
    assert client.get("/link-checker", headers={"X-Origin-Secret": "wrong"}).status_code == 403

    ok = client.get(
        "/", headers={"X-Origin-Secret": ORIGIN_SECRET_VALUE, **PROXY_HEADERS}
    )
    assert ok.status_code == 200
    static = client.get(
        "/static/css/style.css", headers={"X-Origin-Secret": ORIGIN_SECRET_VALUE}
    )
    assert static.status_code == 200
    health = client.get("/healthz")  # still open for Render health checks
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok", "service": "scamshield"}
    proxied_health = client.get(
        "/healthz?probe=1",
        headers={"X-Origin-Secret": ORIGIN_SECRET_VALUE, **PROXY_HEADERS},
    )
    assert proxied_health.status_code == 200
    assert proxied_health.get_json()["origin_locked"] is True
    _dispose(application)


def test_direct_healthz_does_not_expose_diagnostics_when_locked(tmp_path):
    application = _make_app(
        tmp_path, {"TRUST_PROXY": True, "ORIGIN_SECRET": ORIGIN_SECRET_VALUE}
    )
    client = application.test_client()
    spoofed_headers = {
        "X-Forwarded-For": "198.51.100.77, 203.0.113.9, 10.0.0.5",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "evil.example",
    }
    for headers in ({}, spoofed_headers, {"X-Origin-Secret": "wrong"}):
        response = client.get("/healthz?probe=secret-ish", headers=headers)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.get_json() == {"status": "ok", "service": "scamshield"}
        body = response.get_data(as_text=True)
        for leaked in (
            "evil.example",
            "probe=secret-ish",
            "198.51.100.77",
            "203.0.113.9",
            "10.0.0.5",
            ORIGIN_SECRET_VALUE,
            "origin_locked",
            "proxy_trusted",
            "client_ip",
            "forwarded_for_entries",
        ):
            assert leaked not in body
    _dispose(application)


def test_production_healthz_stays_minimal_without_origin_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("ORIGIN_SECRET", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "d" * 64)
    application = _make_app(tmp_path, include_secret=False)
    data = application.test_client().get(
        "/healthz?probe=1", headers={"X-Forwarded-Host": "evil.example"}
    ).get_json()
    assert data == {"status": "ok", "service": "scamshield"}
    _dispose(application)


def test_direct_spoofed_forwarded_for_is_rejected(tmp_path):
    application = _make_app(
        tmp_path, {"TRUST_PROXY": True, "ORIGIN_SECRET": ORIGIN_SECRET_VALUE}
    )
    response = application.test_client().post(
        "/link-checker",
        headers={"X-Forwarded-For": "198.51.100.77, 10.0.0.5", "X-Forwarded-Proto": "https"},
    )
    assert response.status_code == 403
    _dispose(application)


def test_client_supplied_leading_forwarded_for_entries_are_not_trusted(tmp_path):
    application = _make_app(
        tmp_path, {"TRUST_PROXY": True, "ORIGIN_SECRET": ORIGIN_SECRET_VALUE}
    )
    data = application.test_client().get(
        "/healthz",
        headers={
            "X-Origin-Secret": ORIGIN_SECRET_VALUE,
            # A spoofed leading entry followed by the real chain:
            # visitor IP (set by Vercel), then Render's appended hop.
            "X-Forwarded-For": "198.51.100.77, 203.0.113.9, 10.0.0.5",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": VERCEL_HOST,
        },
    ).get_json()
    assert data["forwarded_for_entries"] == 3
    # x_for=2 reads the second entry from the right (the Vercel-supplied IP),
    # never the client-supplied leftmost entry.
    assert data["client_ip"] == "203.0.113.9"
    _dispose(application)


def test_production_trust_proxy_requires_origin_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("ORIGIN_SECRET", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "d" * 64)
    with pytest.raises(RuntimeError, match="ORIGIN_SECRET"):
        _make_app(tmp_path, include_secret=False, extra_config={"TRUST_PROXY": True})


def test_production_uses_origin_secret_from_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "d" * 64)
    monkeypatch.setenv("ORIGIN_SECRET", ORIGIN_SECRET_VALUE)
    application = _make_app(
        tmp_path, include_secret=False, extra_config={"TRUST_PROXY": True}
    )
    assert application.config["ORIGIN_SECRET"] == ORIGIN_SECRET_VALUE
    client = application.test_client()
    assert client.get("/").status_code == 403
    allowed = client.get(
        "/", headers={"X-Origin-Secret": ORIGIN_SECRET_VALUE, **PROXY_HEADERS}
    )
    assert allowed.status_code == 200
    for path in ["/", "/healthz", "/static/css/style.css"]:
        body = client.get(
            path, headers={"X-Origin-Secret": ORIGIN_SECRET_VALUE}
        ).get_data(as_text=True)
        assert ORIGIN_SECRET_VALUE not in body
    _dispose(application)


# ---------------------------------------------------------------------------
# CSRF + uploads through the trusted proxy
# ---------------------------------------------------------------------------

def test_csrf_post_succeeds_through_proxy_and_rejects_foreign_referer(tmp_path):
    application = _make_app(tmp_path, {"TRUST_PROXY": True, "WTF_CSRF_ENABLED": True})
    client = application.test_client()
    page = client.get("/link-checker", headers=PROXY_HEADERS).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

    good = client.post(
        "/link-checker",
        data={"csrf_token": token, "url": "https://www.google.com"},
        headers={**PROXY_HEADERS, "Referer": f"https://{VERCEL_HOST}/link-checker"},
    )
    assert good.status_code == 200
    assert "risk-badge-safe" in good.get_data(as_text=True)

    bad = client.post(
        "/link-checker",
        data={"csrf_token": token, "url": "https://www.google.com"},
        headers={**PROXY_HEADERS, "Referer": "https://evil.example/link-checker"},
    )
    assert bad.status_code == 400
    assert "Form session expired" in bad.get_data(as_text=True)
    _dispose(application)


def test_upload_still_works_through_trusted_proxy(tmp_path):
    application = _make_app(tmp_path, {"TRUST_PROXY": True, "WTF_CSRF_ENABLED": True})
    client = application.test_client()
    page = client.get("/deepfake-checker", headers=PROXY_HEADERS).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

    response = client.post(
        "/deepfake-checker",
        data={"csrf_token": token, "media_file": (io.BytesIO(_png_bytes()), "profile.png")},
        headers={**PROXY_HEADERS, "Referer": f"https://{VERCEL_HOST}/deepfake-checker"},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert "preliminary screening score" in response.get_data(as_text=True).lower()
    uploads = Path(application.config["UPLOAD_FOLDER"])
    assert list(uploads.iterdir()) == []  # temp upload deleted after analysis
    _dispose(application)


# ---------------------------------------------------------------------------
# Production SECRET_KEY handling
# ---------------------------------------------------------------------------

def test_production_requires_secret_key(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        _make_app(tmp_path, include_secret=False)


def test_production_rejects_weak_secret_key(tmp_path, monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "too-short")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        _make_app(tmp_path, include_secret=False)


def test_production_enforced_when_render_env_is_detected(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.setenv("RENDER", "true")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        _make_app(tmp_path, include_secret=False)


def test_local_development_still_starts_without_secret_key(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "development")
    application = _make_app(tmp_path, include_secret=False)
    assert len(application.config["SECRET_KEY"]) >= 32
    _dispose(application)


def test_production_uses_secret_key_from_environment_and_never_exposes_it(tmp_path, monkeypatch):
    strong_secret = "b" * 64
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", strong_secret)
    application = _make_app(tmp_path, include_secret=False)
    assert application.config["SECRET_KEY"] == strong_secret
    client = application.test_client()
    for path in ["/", "/healthz", "/static/css/style.css"]:
        body = client.get(path).get_data(as_text=True)
        assert strong_secret not in body
    _dispose(application)


# ---------------------------------------------------------------------------
# Cache headers + /healthz
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/mail-checker", "/dashboard", "/does-not-exist"])
def test_html_responses_are_never_cached(client, path):
    response = client.get(path)
    assert response.headers.get("Cache-Control") == "no-store"


def test_static_assets_are_not_marked_no_store(client):
    response = client.get("/static/css/style.css")
    assert response.status_code == 200
    assert "no-store" not in response.headers.get("Cache-Control", "")


def test_healthz_returns_ok_json(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "scamshield"
    assert data["origin_locked"] is False
    assert data["forwarded_for_entries"] == 0


def test_healthz_echoes_query_string_for_proxy_verification(client):
    data = client.get("/healthz?probe=1&x=two").get_json()
    assert data["query"] == "probe=1&x=two"


# ---------------------------------------------------------------------------
# Vercel proxy configuration + no backend URL in browser assets
# ---------------------------------------------------------------------------

def test_vercel_config_proxies_every_path_to_render_without_caching():
    config = json.loads((ROOT / "frontend" / "vercel.json").read_text(encoding="utf-8"))
    assert "rewrites" not in config  # one documented catch-all route is used
    routes = config["routes"]
    catch_all = routes[-1]
    assert catch_all == {
        "src": "/(.*)",
        "dest": f"{RENDER_ORIGIN}/$1",
        "transforms": [
            {
                "type": "request.headers",
                "op": "set",
                "target": {"key": "x-origin-secret"},
                "args": "$ORIGIN_SECRET",
                "env": ["ORIGIN_SECRET"],
            }
        ],
    }
    # Literal destination: no env interpolation or ${VAR} placeholders.
    assert catch_all["dest"].startswith(RENDER_ORIGIN + "/")
    assert "$1" in catch_all["dest"]  # original path is preserved
    assert "env" not in catch_all
    assert "methods" not in catch_all  # route matches every HTTP method
    serialized = json.dumps(config)
    assert "${" not in serialized
    assert "RENDER_ORIGIN" not in serialized

    # The cold-start gate is served ahead of the catch-all only for HTML
    # navigations (GET/HEAD) without the short-lived awake cookie.
    gate_routes = [route for route in routes[:-1] if route.get("has")]
    assert len(gate_routes) == 1
    gate = gate_routes[0]
    assert gate["dest"] == "/__scamshield/wake.html"
    assert gate["methods"] == ["GET", "HEAD"]
    assert gate["has"] == [
        {"type": "header", "key": "accept", "value": {"re": "(?i)text/html"}}
    ]
    assert gate["missing"] == [{"type": "cookie", "key": "scamshield_awake"}]
    gate_headers = {key.lower(): value for key, value in gate["headers"].items()}
    assert gate_headers["cache-control"] == "no-store"
    assert "form-action 'none'" in gate_headers["content-security-policy"]

    # Static wake assets are mapped explicitly before the catch-all.
    static_routes = [route for route in routes[:-1] if "has" not in route]
    assert {route["dest"] for route in static_routes} == {
        "/__scamshield/wake.html",
        "/__scamshield/wake.css",
        "/__scamshield/wake.js",
    }

    header_rules = {rule["source"]: rule for rule in config["headers"]}
    header_map = {
        item["key"].lower(): item["value"]
        for item in header_rules["/(.*)"]["headers"]
    }
    assert header_map["x-vercel-enable-rewrite-caching"] == "0"
    wake_headers = {
        item["key"].lower(): item["value"]
        for item in header_rules["/__scamshield/(.*)"]["headers"]
    }
    assert wake_headers["cache-control"] == "no-store"
    assert "form-action 'none'" in wake_headers["content-security-policy"]

    raw = serialized.lower()
    assert "secret_key" not in raw


def test_vercel_root_has_only_wake_assets_and_no_file_can_shadow_the_proxy():
    frontend = ROOT / "frontend"
    assert sorted(p.name for p in frontend.iterdir()) == ["__scamshield", "vercel.json"]
    wake_dir = frontend / "__scamshield"
    assert sorted(p.name for p in wake_dir.iterdir()) == [
        "wake.css",
        "wake.html",
        "wake.js",
    ]
    assert not (frontend / "index.html").exists()


def test_browser_assets_do_not_hardcode_backend_urls():
    files = []
    for folder in [
        ROOT / "app" / "templates",
        ROOT / "app" / "static",
        ROOT / "frontend" / "__scamshield",
    ]:
        files.extend(p for p in folder.rglob("*") if p.is_file())
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        assert "onrender.com" not in text, path
        assert VERCEL_HOST not in text, path
