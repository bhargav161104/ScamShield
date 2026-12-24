"""Tests for the Render free-tier cold-start wake experience.

Covers the Vercel routing gate (GET/HEAD HTML only, never POST), the branded
static wake page, safe retry/timeout/error controller behaviour, and the
in-app duplicate-submit guard.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WAKE_DIR = ROOT / "frontend" / "__scamshield"
VERCEL_CONFIG = ROOT / "frontend" / "vercel.json"
RENDER_ORIGIN = "https://scamshield-nysa.onrender.com"
HTML_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
WAKE_MESSAGE = "Waking up ScamShield… Please wait."


def _find_node() -> str | None:
    env_bin = os.environ.get("NODE_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("node")
    if found:
        return found
    candidates = [
        Path(os.environ.get("ProgramFiles", "")) / "nodejs" / "node.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "nodejs" / "node.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


NODE_BIN = _find_node()


def _load_routes() -> list[dict]:
    return json.loads(VERCEL_CONFIG.read_text(encoding="utf-8"))["routes"]


def _condition_matches(condition: dict, headers: dict, cookies: set[str]) -> bool:
    kind = condition["type"]
    key = condition.get("key", "")
    if kind == "cookie":
        return key in cookies
    if kind == "header":
        actual = headers.get(key.lower(), "")
        spec = condition.get("value")
        if spec is None:
            return key.lower() in headers
        if isinstance(spec, str):
            return re.search(spec, actual) is not None
        if "re" in spec:
            return re.search(spec["re"], actual) is not None
        if "eq" in spec:
            return actual == spec["eq"]
        if "pre" in spec:
            return actual.startswith(spec["pre"])
        if "suf" in spec:
            return actual.endswith(spec["suf"])
    raise AssertionError(f"Unsupported route condition in test helper: {condition}")


def _route_matches(
    route: dict,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    cookies: set[str] | None = None,
) -> bool:
    headers = {key.lower(): value for key, value in (headers or {}).items()}
    cookies = cookies or set()
    methods = route.get("methods")
    if methods and method not in methods:
        return False
    if re.fullmatch(route["src"], path) is None:
        return False
    for condition in route.get("has", []):
        if not _condition_matches(condition, headers, cookies):
            return False
    for condition in route.get("missing", []):
        if _condition_matches(condition, headers, cookies):
            return False
    return True


def _first_route(
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    cookies: set[str] | None = None,
) -> dict:
    routes = _load_routes()
    for route in routes:
        if _route_matches(route, method, path, headers, cookies):
            return route
    raise AssertionError(f"No Vercel route matched {method} {path}")


def test_html_get_and_head_navigation_shows_wake_page_before_awake_cookie():
    for method in ("GET", "HEAD"):
        for path in ("/", "/link-checker", "/dashboard", "/about", "/does-not-exist"):
            route = _first_route(method, path, {"Accept": HTML_ACCEPT})
            assert route["dest"] == "/__scamshield/wake.html"
            headers = {key.lower(): value for key, value in route["headers"].items()}
            assert headers["cache-control"] == "no-store"
            assert "form-action 'none'" in headers["content-security-policy"]
            assert "script-src 'self'" in headers["content-security-policy"]


def test_awake_cookie_skips_wake_gate_and_proxies_directly_to_render():
    route = _first_route(
        "GET",
        "/link-checker",
        {"Accept": HTML_ACCEPT},
        cookies={"scamshield_awake"},
    )
    assert route == _load_routes()[-1]
    assert route["dest"] == f"{RENDER_ORIGIN}/$1"
    assert "methods" not in route


def test_post_requests_never_match_wake_gate_and_are_proxied_once():
    routes = _load_routes()
    catch_all = routes[-1]
    for path in ("/link-checker", "/message-checker", "/deepfake-checker", "/loan-scanner"):
        route = _first_route("POST", path, {"Accept": HTML_ACCEPT})
        assert route == catch_all
        assert route["dest"] == f"{RENDER_ORIGIN}/$1"
        for wake_route in routes[:-1]:
            assert not _route_matches(
                wake_route, "POST", path, {"Accept": HTML_ACCEPT}, set()
            )


def test_health_api_and_static_assets_bypass_the_wake_gate():
    catch_all = _load_routes()[-1]
    for path in (
        "/healthz",
        "/api/dashboard/stats",
        "/static/css/style.css",
        "/static/js/main.js",
    ):
        route = _first_route("GET", path, {"Accept": HTML_ACCEPT})
        assert route == catch_all

    # The same-origin health fetch uses Accept: application/json.
    route = _first_route("GET", "/healthz", {"Accept": "application/json"})
    assert route == catch_all


def test_wake_assets_are_served_by_vercel_with_security_headers():
    expected = {
        "/__scamshield/wake.css": "/__scamshield/wake.css",
        "/__scamshield/wake.js": "/__scamshield/wake.js",
        "/__scamshield/wake": "/__scamshield/wake.html",
        "/__scamshield/wake.html": "/__scamshield/wake.html",
    }
    for path, destination in expected.items():
        route = _first_route("GET", path, {"Accept": "*/*"})
        assert route["dest"] == destination
        headers = {key.lower(): value for key, value in route["headers"].items()}
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert "form-action 'none'" in headers["content-security-policy"]


def test_wake_page_has_branding_loading_message_spinner_and_retry_control():
    html = (WAKE_DIR / "wake.html").read_text(encoding="utf-8")
    assert WAKE_MESSAGE in html
    assert f"<title>{WAKE_MESSAGE}</title>" in html
    assert "Scam" in html and "Shield" in html
    assert "data-wake-spinner" in html
    assert "wake-spinner-ring" in html
    assert "Waking up ScamShield" in html  # accessible spinner label
    assert 'data-wake-error role="alert" hidden' in html
    assert 'type="button" data-wake-retry' in html
    assert 'href="/__scamshield/wake.css"' in html
    assert 'src="/__scamshield/wake.js" defer' in html
    assert "<form" not in html.lower()
    assert "style=" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE)
    assert "onrender.com" not in html.lower()


def test_wake_styles_and_controller_support_spinner_retry_timeout_and_errors():
    css = (WAKE_DIR / "wake.css").read_text(encoding="utf-8")
    assert ".wake-spinner-ring" in css
    assert "@keyframes wake-spin" in css
    assert "prefers-reduced-motion: reduce" in css
    assert '[data-wake-root][data-state="error"] .wake-spinner' in css

    js = (WAKE_DIR / "wake.js").read_text(encoding="utf-8")
    assert 'healthUrl: "/healthz"' in js
    assert 'method: "GET"' in js
    assert 'cache: "no-store"' in js
    assert "AbortController" in js
    assert "requestTimeoutMs: 20000" in js
    assert "maxWaitMs: 120000" in js
    assert "readyCookieName: \"scamshield_awake\"" in js
    assert "readyCookieMaxAgeSeconds: 600" in js
    assert "window.location.replace(window.location.href)" in js
    assert "controller.retry()" in js
    assert "setState(\"timeout\"" in js
    assert "onTimeout" in js
    assert '"POST"' not in js
    assert ".submit(" not in js
    assert "innerHTML" not in js
    assert "onrender.com" not in js.lower()


def test_wake_controller_behaviour_loading_retry_timeout_and_errors_with_node():
    if NODE_BIN is None:
        pytest.skip("Node.js is required to execute the browser wake controller tests")
    js_test = ROOT / "tests" / "js" / "wake_controller.test.js"
    result = subprocess.run(
        [NODE_BIN, str(js_test)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    assert "fail 0" in result.stdout.lower()


def test_slow_or_duplicate_form_submissions_are_never_replayed():
    js = (ROOT / "app" / "static" / "js" / "main.js").read_text(encoding="utf-8")
    assert 'form.dataset.submitting === "true"' in js
    assert "event.preventDefault();" in js
    assert "form.submit(" not in js
    assert "requestSubmit(" not in js
    assert WAKE_MESSAGE in js
    assert "Your form was submitted once." in js
    css = (ROOT / "app" / "static" / "css" / "style.css").read_text(encoding="utf-8")
    assert ".slow-submit-overlay" in css
    assert ".slow-submit-spinner" in css
    assert "@keyframes slow-submit-spin" in css


def test_healthz_is_safe_for_wake_polling_without_session_or_csrf_side_effects(client):
    response = client.get("/healthz", headers={"Accept": "application/json"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "scamshield"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Set-Cookie" not in response.headers


def test_wake_config_preserves_security_and_catch_all_proxy(client, app):
    assert app.config["WTF_CSRF_SSL_STRICT"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    config = json.loads(VERCEL_CONFIG.read_text(encoding="utf-8"))
    catch_all = config["routes"][-1]
    assert catch_all["transforms"][0]["type"] == "request.headers"
    assert catch_all["transforms"][0]["args"] == "$ORIGIN_SECRET"
    assert catch_all["transforms"][0]["env"] == ["ORIGIN_SECRET"]
    raw = json.dumps(config).lower()
    assert "secret_key" not in raw
    assert "${" not in raw
