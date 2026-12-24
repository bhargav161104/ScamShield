# ScamShield Architecture

This document explains how ScamShield is structured, which file is responsible for what, and how a request flows through the system. Diagrams use Mermaid (render on GitHub, GitLab, VS Code with a Markdown preview extension, or https://mermaid.live) with plain-text fallbacks where helpful.

---

## 1. System overview

ScamShield is a **monolithic Flask application** (app factory pattern) served by the Flask development server on `127.0.0.1`. It uses server-rendered Jinja2 templates, vanilla JavaScript, SQLite and locally stored scikit-learn model files. There is no external service dependency except the optional Chart.js CDN on the dashboard.

```mermaid
flowchart TB
    User[User Browser] -->|HTTP localhost:5000| Flask[Flask App Factory app/__init__.py]

    subgraph Middleware["Request Middleware"]
        CSRF[Flask-WTF CSRFProtect]
        LIM[Flask-Limiter per-route limits]
        HDR[after_request security headers]
        ERR[error handlers 400/404/413/429/500]
    end

    Flask --> CSRF --> LIM --> Routes[app/routes.py Blueprint main]

    Routes -->|renders| Templates[Jinja2 templates app/templates]
    Routes -->|POST check| Modules[app/modules checkers]
    Routes -->|metadata only| DB[(SQLite database/scamshield.db)]
    Routes -->|JSON poll| Stats[get_dashboard_stats]

    subgraph Modules["Checker Modules"]
        Link[link_checker.py]
        Msg[message_checker.py]
        Mail[mail_checker.py]
        Loan[loan_scanner.py]
        Job[job_checker.py]
        Fake[deepfake_checker.py]
    end

    Modules --> Scoring[app/scoring.py]
    Link --> Features[utils/features.py]
    Link --> ML[utils/ml_utils.py]
    Msg --> ML
    Mail --> Features
    Loan --> Androguard[Androguard static APK read]
    Fake --> CV[OpenCV + Pillow + NumPy]

    ML --> Models[(models/*.joblib)]
    Features --> Train[train.py]
    Train --> Models
    Train --> Datasets[(datasets/*.csv)]

    Stats --> DB
    Templates --> Static[static/css + static/js]
```

### Plain-text component map

```
Browser
  |
  v
Flask app factory (app/__init__.py)
  |-- extensions: SQLAlchemy, CSRFProtect, Limiter
  |-- hooks: security headers, error handlers, template globals
  |
  v
Blueprint "main" (app/routes.py)
  |-- GET pages: /, /about, 6 checker pages, /dashboard, /api/dashboard/stats
  |-- POST checkers: /link-checker, /message-checker, /mail-checker,
  |                  /loan-scanner, /job-checker, /deepfake-checker
  |
  +--> app/modules/*.py  --> app/scoring.py (standard result dict)
  |          |--> utils/features.py, utils/ml_utils.py --> models/*.joblib
  |          |--> Androguard (APK manifest), OpenCV/Pillow (media)
  |
  +--> app/database.py   --> SQLite (metadata only)
  |
  +--> app/templates/ + app/static/
```

---

## 2. Directory layout and responsibilities

```
ScamShield/
├── run.py                      # Entry point: loads .env, create_app(), app.run(127.0.0.1:PORT)
├── train.py                    # Offline training script for URL and message models
├── requirements.txt            # Pinned dependencies (see Smart App Control note in README)
├── .env / .env.example         # Secrets and runtime settings
├── app/
│   ├── __init__.py             # create_app(config=None), CSP string, headers, error handlers
│   ├── routes.py               # Blueprint "main", upload helpers, form handling
│   ├── scoring.py              # SAFE/SUSPICIOUS/DANGEROUS thresholds, combine_rule_and_ml, build_result
│   ├── database.py             # db = SQLAlchemy(), CheckRecord, record_check, get_dashboard_stats
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── link_checker.py     # rule_analysis(), analyze_link()
│   │   ├── message_checker.py  # rule_analysis(), analyze_message()
│   │   ├── mail_checker.py     # parse_email(), analyze_email()
│   │   ├── loan_scanner.py     # analyze_permissions(), analyze_apk(), extract_permissions_from_apk()
│   │   ├── job_checker.py      # analyze_job_offer()
│   │   └── deepfake_checker.py # analyze_image(), analyze_video(), analyze_media()
│   ├── templates/              # base.html, _result.html, pages, dashboard.html, error.html
│   └── static/
│       ├── css/style.css
│       └── js/main.js, js/dashboard.js
├── utils/
│   ├── features.py             # FEATURE_NAMES, URL parsing, brand lists, extract_url_features()
│   ├── validators.py           # validate_url_input(), validate_message_text(), validate_email_input(), permission/upload helpers
│   └── ml_utils.py             # load_model_artifact() cache, positive_class_probability()
├── datasets/                   # demo_urls.csv, demo_messages.csv, README.md
├── models/                     # url_model.joblib/.json, message_model.joblib/.json
├── database/                   # scamshield.db (auto-created)
├── uploads/                    # temporary uploads only (deleted in finally)
├── docs/                       # this and other documentation
└── tests/                      # pytest suite
```

### Layer responsibilities

| Layer | Files | Must NOT do |
|---|---|---|
| Presentation | `app/templates/*`, `app/static/*` | Contain inline `<script>` or `style=` attributes (CSP); echo raw user content unescaped |
| HTTP / orchestration | `app/routes.py`, `app/__init__.py` | Contain scoring logic or store user content in the DB |
| Domain logic | `app/modules/*`, `app/scoring.py`, `utils/features.py` | Touch Flask request/session objects; read/write the database |
| Persistence | `app/database.py` | Store URLs, messages, filenames or any user content |
| ML artefacts | `train.py`, `models/*`, `utils/ml_utils.py` | Train at request time; fake metrics |

---

## 3. Request flow: checker form submission

```mermaid
sequenceDiagram
    actor U as User
    participant B as Browser
    participant F as Flask (middleware)
    participant R as routes.py
    participant V as utils/validators.py
    participant M as Module (e.g. link_checker)
    participant S as scoring.py
    participant DB as database.py
    participant T as Jinja2 templates

    U->>B: Submit form (URL / message / email / APK / job / media)
    B->>F: POST /link-checker + csrf_token
    F->>F: CSRFProtect validates token (400 if bad)
    F->>F: Flask-Limiter checks route limit (429 if exceeded)
    F->>F: MAX_CONTENT_LENGTH check (413 if too large)
    F->>R: Dispatch to view function
    R->>V: Validate and normalise input
    alt invalid input
        R->>T: Render page with errors, HTTP 400
        T-->>B: HTML (no DB record)
    else valid input
        R->>M: analyze_xxx(input)
        M->>S: combine_rule_and_ml(rule_score, ml_probability)
        M->>S: build_result(score, reasons, recs, methods, extra)
        S-->>M: standard result dict
        M-->>R: result
        R->>DB: record_check(check_type, result)
        DB-->>R: record (id, timestamp)
        R->>T: Render page with result + check_id
        T-->>B: HTML result page (score, reasons, recs, helpline)
    end
    F->>F: after_request adds security headers
```

### Upload handling (Loan App Scanner, Deepfake Checker)

1. Request arrives (multipart) - Flask enforces `MAX_CONTENT_LENGTH = 40 MB` (else 413 friendly page).
2. Route checks the filename extension and file size (APK/MP4 <= 25 MB, image <= 10 MB).
3. File is saved to `UPLOAD_FOLDER` with a random hex name + validated extension (`_save_temp_upload`).
4. Module performs **static/read-only** analysis.
   - APK: `zipfile.is_zipfile` -> `AndroidManifest.xml` presence -> Androguard `APK(...)` reads metadata/permissions.
   - Media: Pillow `verify()` + OpenCV decode; MP4 via `cv2.VideoCapture` sampling up to 16 frames.
5. `finally:` `_safe_remove(path)` deletes the temp file whether analysis succeeded or failed.
6. Only the metadata record is stored; on error the page returns 400 with a clear message and the uploads folder remains empty.

---

## 4. Module pipeline inside the checkers

### 4.1 Link Checker

```
URL text
  -> utils/validators.validate_url_input()
  -> utils/features.parse_url() / registrable_domain()
  -> link_checker.rule_analysis()  -> rule_score, reasons, findings, keywords, brands
  -> utils/features.extract_url_features()  -> 20-float vector
  -> utils/ml_utils.load_model_artifact("url_model.joblib")
  -> positive_class_probability(model, [features]) -> ml_probability
  -> scoring.combine_rule_and_ml(rule_score, ml_probability)  (65% rules / 35% ML)
  -> scoring.build_result(...)
```

### 4.2 Message Checker

```
Message text (memory only)
  -> validators.validate_message_text()
  -> message_checker.rule_analysis()
       10 category regex rules (negation-aware for OTP category)
       + task+payment bonus, urgency, secrecy, suspicious embedded links
       (embedded URLs reuse link_checker.rule_analysis())
  -> TF-IDF + LogisticRegression pipeline predict_proba -> ml_probability
  -> scoring.combine_rule_and_ml()
  -> scoring.build_result()
```

### 4.3 Mail Checker

```
Email text (headers + body, memory only) + optional explicit sender_email
  -> validators.validate_email_input() (10..10000 chars) + EMAIL_RE check on sender
  -> mail_checker.parse_email()
       folded header lines, "Name" <addr>, stops at first blank line -> body
  -> message_checker.rule_analysis(subject + "\n" + body)
       10 scam categories, urgency, secrecy, task+payment, embedded link rules
  -> email-specific rules
       sender domain: free email +6, punycode +15, suspicious TLD +12,
                      2+ hyphens +6, brand impersonation +30
       display name:  brand spoof +25 / authority phrase +15
       Reply-To domain != From domain +15
       unnegated credential request +20
       dangerous attachment mention / macros +15
  -> clamp 0..100 -> scoring.build_result(...)  (rule score only, no ML)
```

### 4.4 Loan App Scanner

```
APK upload path                       Manual permissions textarea
  -> zip + AndroidManifest check        -> validators.parse_permissions_input()
  -> Androguard APK(apk_path)           -> normalize_permissions()
     get_permissions(), get_package()...
  -> loan_scanner.analyze_permissions()
       PERMISSION_RISKS (23 permissions, fixed points)
       + RISKY_COMBINATIONS (Contacts+SMS+Call logs, Contacts+Location+SMS, SMS+Phone state)
       + recommendations and disclaimer note
  -> scoring.build_result()  (rule score only)
```

### 4.5 Job Offer Checker

```
description + company_name + recruiter_email + salary_offered
            + interview_conducted + payment_requested + documents_requested
  -> job_checker.analyze_job_offer()
       8 FAKE_JOB_PATTERNS regex rules with weights
       + checkbox/field rules (payment, no interview, documents)
       + _salary_warning(salary_offered)
       + email domain check (free email = +8 minor warning only)
       + company name checks
  -> scoring.build_result()  (rule score only)
```

### 4.6 Deepfake Checker

```
JPG / JPEG / PNG                         MP4
  -> Pillow verify + decode                -> cv2.VideoCapture
  -> metadata marker scan (+25)            -> sample <= 16 frames (seek or sequential)
  -> compression inconsistency (+16)       -> per-frame noise stats (+18 / +15)
  -> noise inconsistency (+16)             -> frame-to-frame jump (+14)
  -> Haar face detection                   -> face vs background noise on <= 6 frames (+18)
     face/background noise (+18)
     face sharpness (+12)
  -> scoring.build_result(..., extra={"disclaimer": DISCLAIMER, ...})
```

### 4.7 Score combination

```
rule_score (0-100) ----* 0.65 ----+
                                   +--> / (0.65+0.35) --> clamp 0..100 --> round
ml_probability*100 ---* 0.35 -----+                         |
                                                             v
                            >= 70 DANGEROUS | >= 30 SUSPICIOUS | else SAFE
```

If a model file is missing, `ml_probability` is `None` and the rule score is used directly (the app remains functional).

---

## 5. Live dashboard flow

```mermaid
sequenceDiagram
    actor U as User
    participant B as Browser (dashboard.html + dashboard.js)
    participant F as Flask /dashboard
    participant R as /api/dashboard/stats
    participant DB as database.py / SQLite

    U->>F: GET /dashboard
    F->>DB: get_dashboard_stats(latest_limit=10, days=7)
    DB-->>F: stats dict
    F-->>B: HTML with data-stats="{{ stats|tojson|forceescape }}" + chart canvases
    B->>B: Parse data-stats, render stat cards, table, 3 Chart.js charts
    loop every 5 seconds
        B->>R: fetch('/api/dashboard/stats', {cache: 'no-store'})
        R->>DB: get_dashboard_stats(...)
        DB-->>R: fresh stats
        R-->>B: JSON + Cache-Control: no-store
        B->>B: Update cards, table rows (DOM APIs/textContent), chart data, "updated" time
    end
```

Statistics returned by `/api/dashboard/stats`:

```json
{
  "total_checks": 3,
  "safe": 1,
  "suspicious": 0,
  "dangerous": 2,
  "results_by_risk": {"SAFE": 1, "SUSPICIOUS": 0, "DANGEROUS": 2},
  "by_type": {"link": 1, "message": 1, "email": 0, "loan_app": 1, "job_offer": 0, "deepfake": 0},
  "type_labels": {"link": "Link Check", "message": "Message Check", "email": "Mail Check", "loan_app": "Loan App Check", "job_offer": "Job Offer Check", "deepfake": "Deepfake Check"},
  "daily_activity": [{"date": "2026-12-08", "label": "08 Dec", "count": 0}, "..."],
  "latest_checks": [
    {"check_id": 3, "check_type": "loan_app", "check_type_label": "Loan App Check", "risk_level": "DANGEROUS", "risk_score": 73, "timestamp": "2026-12-14 10:31 UTC"}
  ],
  "generated_at": "2026-12-14 10:31:05 UTC"
}
```

---

## 6. Frontend architecture and CSP

- **`base.html`** defines the page shell: head (stylesheet `css/style.css`), header/navigation (mobile toggle `[data-nav-toggle]`), skip link, main content block, footer with helpline info and "Created by Bhargav", an animated fixed `.bg-scene` layer (grid, radar sweep, orbs, beam, code-rain canvas `[data-bg-code]`, moving scan line `.bg-scan`, constellation canvas `[data-bg-net]`, all `aria-hidden` and `pointer-events: none`), then `js/main.js` and an `extra_scripts` block.
- **`_result.html`** is the shared result partial: risk badge, `<progress max="100" value="...">` score bar, helpline banner for DANGEROUS, optional disclaimer, reasons list, recommendations list, detection-method tags.
- **`main.js`**: mobile nav toggle (Escape/resize handling), form submit loading state (disable button, swap label, restore on `pageshow`), character counters, and the canvas background animations (radar/constellation/code rain) with a throttled interval, device-pixel-ratio cap of 2, pause on hidden tab and a static frame when `prefers-reduced-motion` is set.
- **`dashboard.js`**: reads `[data-dashboard]`, parses `data-stats`, builds three Chart.js charts (the module bar chart has 6 colours, one per check type), polls every 5 s with an in-flight guard, updates DOM using `createElement`/`textContent`, degrades gracefully if `window.Chart` is unavailable.
- **Content Security Policy** (sent on every response):

```
default-src 'self';
script-src 'self' https://cdn.jsdelivr.net;
style-src 'self';
img-src 'self' data:;
font-src 'self';
connect-src 'self';
object-src 'none';
base-uri 'self';
frame-ancestors 'none';
form-action 'self'
```

Consequences: **no inline scripts, no inline `style=` attributes, no inline event handlers**; all dynamic data reaches the page through `data-*` attributes or `fetch` JSON. Tests assert there are no inline scripts/styles on any page.

---

## 7. Configuration and startup

`run.py`:
1. Loads `.env` via `python-dotenv`.
2. Calls `create_app()` from `app`.
3. Runs `app.run(host="127.0.0.1", port=PORT, debug=FLASK_DEBUG)`.

`create_app(config=None)` in `app/__init__.py` sets defaults (overridable by the `config` dict used in tests):
- `SECRET_KEY` from env or random; `SQLALCHEMY_DATABASE_URI` pointing to `database/scamshield.db`; `MAX_CONTENT_LENGTH = 40 MB`; `UPLOAD_FOLDER = uploads/`; cookie flags; session lifetime 1 hour; `WTF_CSRF_TIME_LIMIT = 7200` seconds; `RATELIMIT_ENABLED = True`, `RATELIMIT_STORAGE_URI = "memory://"`, `RATELIMIT_HEADERS_ENABLED = True`.
- Initialises `db`, `csrf`, `limiter`; registers the `main` blueprint; calls `init_db(app)` (`db.create_all()`).
- Registers context processor values (`helpline_number`, `complaint_website`, `current_year`).

### Testing architecture

- `tests/conftest.py` builds the app with a **temporary SQLite file and temporary uploads folder per test** and disables CSRF/rate limiting for normal tests, with separate fixtures (`csrf_app`, `rate_limited_app`) that re-enable them.
- API functions in modules (`analyze_link`, `analyze_message`, `analyze_email`, ...) are pure functions independent of Flask, so they are unit-tested directly; route tests use Flask's test client.

---

## 8. Design decisions and trade-offs

| Decision | Why | Trade-off |
|---|---|---|
| Rule score weighted 65% over ML 35% | Rules are explainable and predictable; ML adds signal but demo models are weak | Configurable future weighting |
| Common result dict from `build_result()` | One template and one scoring scale for all modules; easy to add modules | Less module-specific layout freedom |
| No network access to submitted URLs | Safe, private, works offline, avoids legal/hosting issues | Cannot see live page content or redirects |
| Static APK analysis only | Safe on a student laptop; no Android emulator/sandbox needed | Cannot observe runtime behaviour |
| Classical media forensics for deepfake screening | Runs on CPU, no training data or GPU needed | Much weaker than neural detectors; clearly disclaimed |
| Metadata-only DB records | Privacy by design; dashboard needs only counts and labels | No per-user history or content search |
| In-memory rate limit storage | Zero setup for local demo | Resets on restart; single-process only |
| Chart.js via CDN only on dashboard | Keeps CSP simple; page still usable offline | Charts need internet; cards/table work without it |
| `WTF_CSRF_TIME_LIMIT = 2 * 60 * 60` (int seconds) | Flask-WTF compares token age against this value | Tokens expire after 2 hours |

---

## 9. Extension points

- **New checker module:** create `app/modules/new_checker.py` with `analyze_*()` returning `build_result(...)`; add a route + template extending `base.html` including `_result.html`; add a label in `CHECK_TYPE_LABELS` and allow the type in `CHECK_TYPES` (and any migration note for the DB check constraint - the column is a free VARCHAR, so only the app-level tuple needs updating); add tests.
- **New URL feature:** append to `FEATURE_NAMES` and `extract_url_features()` in `utils/features.py`, then retrain with `train.py` (the saved metadata records feature order).
- **Production deployment:** the app is designed to run on Render with Gunicorn (`run:app`) behind the Vercel reverse proxy described in section 10: set `APP_ENV=production`, `TRUST_PROXY=1`, `ORIGIN_SECRET` (matching Vercel), `PUBLIC_ORIGIN=https://scamshield-secure.vercel.app`, `SESSION_COOKIE_SECURE=1` and a strong `SECRET_KEY` in Render environment variables; use a persistent limiter storage (e.g. Redis) if you ever scale beyond a single instance.

---

## 10. Production deployment topology (Vercel -> Render)

```mermaid
flowchart LR
    B[Visitor browser] -->|https://scamshield-secure.vercel.app| V[Vercel routing layer]
    V -->|GET/HEAD HTML without scamshield_awake cookie| W[Static wake page /__scamshield/wake.html]
    W -->|poll same-origin GET /healthz| V
    V -->|awake cookie set, POST, API, static, healthz| C[catch-all route to https://scamshield-nysa.onrender.com + x-origin-secret]
    C --> R[Render web service gunicorn run:app]
    R --> G{x-origin-secret matches ORIGIN_SECRET}
    G -->|yes| P[ProxyFix TRUST_PROXY=1]
    G -->|no 403| X[Rejected]
    P --> F[Flask app]
    F --> DB[(SQLite ephemeral)]
```

```
Browser (only sees scamshield-secure.vercel.app)
  -> Vercel project, Root Directory frontend/, routes in frontend/vercel.json in order:
       1. /__scamshield/wake.css and /__scamshield/wake.js -> static assets served by Vercel
       2. /__scamshield/wake(.html)? -> /__scamshield/wake.html
       3. cold-start gate: methods GET/HEAD, Accept matches text/html, no scamshield_awake cookie,
          path excludes __scamshield/, healthz, api/, static/ -> dest /__scamshield/wake.html
          (no-store, security headers, CSP script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none')
       4. catch-all: src "/(.*)" -> dest "https://scamshield-nysa.onrender.com/$1" (literal URL, no env interpolation)
          transform sets x-origin-secret from Vercel env ORIGIN_SECRET; header x-vercel-enable-rewrite-caching: 0
  -> Render keeps X-Forwarded-For (single visitor IP set by Vercel) and appends its own hop -> 2 entries
     X-Forwarded-Proto=https, X-Forwarded-Host=scamshield-secure.vercel.app
  -> Flask origin check (constant-time compare of x-origin-secret; /healthz stays open for Render health checks but returns only status/service unless the valid secret is present)
  -> Flask ProxyFix (x_for=2, x_proto=1, x_host=1) restores visitor IP, HTTPS scheme and public host
  -> PUBLIC_ORIGIN pins request.host/scheme to https://scamshield-secure.vercel.app before CSRF validation; Render's Host header is *.onrender.com
  -> Flask routes / templates / checkers respond; HTML + JSON carry Cache-Control: no-store
```

Cold-start flow while Render is asleep:

1. A visitor opens any HTML page; with no `scamshield_awake` cookie, Vercel answers immediately with the static branded wake page ("Waking up ScamShield… Please wait.", spinner, status line, hidden error panel with retry button) instead of waiting on the sleeping Render request.
2. `wake.js` polls same-origin `GET /healthz` through the catch-all proxy (so Vercel still attaches `x-origin-secret`). Requests are sequential `GET`s with `cache: "no-store"` and `Accept: application/json`; each attempt has a 20 s `AbortController` timeout, retries back off from 2.5 s to a 5 s cap, and an overall 120 s deadline stops polling and reveals the retry panel. Any non-200 status, network failure or malformed payload is treated as "not ready yet"; only HTTP 200 with `{"status":"ok","service":"scamshield"}` advances the state.
3. On readiness the controller writes `scamshield_awake=1; Path=/; Max-Age=600; SameSite=Lax` (plus `Secure` on HTTPS) and calls `window.location.replace(window.location.href)` on the exact original URL, which now bypasses the gate and proxies to the awake Flask app. The 10-minute lifetime is shorter than Render's ~15-minute idle sleep, so normal browsing skips the wake page.
4. POST/PUT/PATCH/DELETE requests never match the gate and are proxied once; the wake page contains no forms and `wake.js` never submits or replays requests. Inside Flask, `main.js` additionally blocks duplicate submit events with `preventDefault()` and, after 6 s, shows a branded slow-submit overlay stating the form was already submitted once; it never re-submits, and clears on `pageshow`.
5. No paid service, external uptime monitor, new backend route or new environment variable is involved; `/healthz` remains a lightweight, session-free `GET` with no `Set-Cookie` and `no-store`.

- **Why a literal `routes` destination:** Vercel's documented external catch-all route takes a fixed URL plus `$1` for the original path; query string, method, headers and body are forwarded. The only `env` use is the documented `request.headers` transform whitelist for `ORIGIN_SECRET`, not destination interpolation. The exact file is validated against Vercel's official schema at `https://openapi.vercel.sh/vercel.json`, whose route transform schema allows `type: request.headers`, `op: set`, `target.key`, `args`, and `env` (environment variable names replaced at runtime in `args`).
- **Why `frontend/` holds only `vercel.json` plus the `__scamshield/` wake assets and no `index.html`:** Vercel checks the filesystem before routes/rewrites, so a static `index.html` in the deploy root would shadow the proxy (the old placeholder now lives in `docs/legacy-frontend-placeholder.html`). The wake page and its CSS/JS are intentionally small static files under the reserved `/__scamshield/` path: the gate route rewrites HTML navigations there, and the filesystem routes serve them before the catch-all, so they never shadow real Flask routes. They contain no backend URL, secret or inline code and carry the same security headers plus a strict CSP.
- **Why the origin lock exists:** Render's public URL can be called directly, and Render preserves client-supplied `X-Forwarded-For` values before appending its own. Vercel attaches `x-origin-secret` (set, so a visitor cannot supply it) to every proxied request; Flask rejects any other request, so spoofed forwarding headers never reach ProxyFix. In production `TRUST_PROXY=1` requires `ORIGIN_SECRET`.
- **Why `PUBLIC_ORIGIN` exists:** Flask-WTF's HTTPS CSRF validation compares the browser `Referer` with `https://{request.host}/`. Behind the Vercel -> Render proxy the browser sends `Referer: https://scamshield-secure.vercel.app/...`, but Render delivers `Host: scamshield-nysa.onrender.com` unless the app canonicalises it; even with `ProxyFix`, relying on Render preserving `X-Forwarded-Host` is fragile. `PUBLIC_ORIGIN` pins the WSGI host and scheme to the configured public origin after `ProxyFix` (before Flask parses the request and before CSRF runs). Without it every browser POST fails with HTTP 400 "Form session expired" whenever the host does not match the Referer.
- **Why `x_for=2`:** Vercel's docs say it overwrites `X-Forwarded-For` with the visitor's public IP; Render appends the connecting hop, giving two entries. ProxyFix reads the second from the right (the Vercel-supplied IP), never a leftmost client-supplied entry. Confirm on the live service with `/healthz?probe=1` (`client_ip`, `forwarded_for_entries`, `query`, `origin_locked`).
- **Why no-store everywhere:** proxied responses pass through Vercel's CDN, so both the Vercel header rule (`x-vercel-enable-rewrite-caching: 0`) and Flask's `Cache-Control: no-store` on HTML/JSON prevent caching of CSRF tokens and private check results. Static assets are still cacheable.
- **Status endpoint:** `GET /healthz` stays unauthenticated for Render health checks but returns only `status` and `service` to direct/unauthenticated production requests (no diagnostics, no reflected headers or query). With the valid `x-origin-secret` (Vercel route) or in local development it returns `status`, `scheme`, `host`, `secure`, `client_ip`, `proxy_trusted`, `origin_locked`, `forwarded_for_entries` and `query` for verifying the deployed proxy chain.
- **Uploads:** the existing 40 MB request / 10 MB image / 25 MB video-APK limits are unchanged. Vercel Functions cap request bodies at 4.5 MB, but the catch-all route is handled by Vercel's routing layer, not a Function; this must be confirmed with a real >4.5 MB upload after deployment.
- **Exact Render/Vercel settings** are listed in the README Deployment section.
