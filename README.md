# ScamShield

**AI-Based Cybercrime Detection and Awareness Website for India** - a final-year academic project, **Created by Bhargav**.

ScamShield is a locally hosted Flask web application that helps users check suspicious links, messages, emails, loan apps, job offers and images/videos for common fraud warning signs. Every check returns a clear **0-100 risk score**, the **reasons** behind it, and **practical recommendations**, with emergency reporting guidance (Indian Cyber Crime Helpline **1930** / [cybercrime.gov.in](https://cybercrime.gov.in/)) when the risk is high. The interface uses a cybersecurity / ethical-hacker style animated background (code rain, radar sweep, scanning line, network constellation).

> ScamShield is a **screening and awareness aid**, not proof. A low score does not guarantee that something is genuine, and a high score can occasionally be a false alarm.

---

## Features at a glance

| # | Module | Route | What it does |
|---|--------|-------|--------------|
| 1 | Link Checker | `/link-checker` | Parses a URL as text only (never opens it). Rule-based scoring + Random Forest classifier on 20 URL features. Detects fake bank/UPI domains, IP hosts, shorteners, suspicious TLDs, brand impersonation, etc. |
| 2 | Message Checker | `/message-checker` | Detects fake KYC, "digital arrest" threats, OTP theft, account-block threats, fake parcel fees, lottery, task-based earning scams, investment fraud, fake customer care and payment requests. Rules + TF-IDF/Logistic Regression model. Message text is **never stored or logged**. |
| 3 | Mail Checker | `/mail-checker` | Paste a suspicious email (headers and body) plus an optional sender address. Rule-based analysis of sender domain vs brand names, display-name spoofing, Reply-To mismatches, suspicious TLDs/punycode, credential requests, dangerous attachments and embedded links, reusing Message Checker and Link Checker rules. Email text is **never stored or logged**. |
| 4 | Loan App Scanner | `/loan-scanner` | Upload an APK for **static** manifest/permission analysis with Androguard (never installed or executed), or paste permissions manually. Scores risky permissions and dangerous combinations such as Contacts + SMS + Call logs. |
| 5 | Job Offer Checker | `/job-checker` | Rule-based detection of fake job offers: registration/training fees, no interview, unrealistic salaries, document requests, fake government jobs, WhatsApp/Telegram-only contact, Gmail-only recruiters (minor warning only). |
| 6 | Deepfake Checker | `/deepfake-checker` | Preliminary screening of JPG/JPEG/PNG images and MP4 videos (up to 16 sampled frames): editing/AI tool metadata markers, compression and noise inconsistencies, face-region vs background comparison. |
| 7 | Live Cybersecurity Dashboard | `/dashboard` | Real statistics from the local SQLite database: totals by risk level and module, 7-day daily activity, latest checks table, Chart.js charts that auto-refresh every 5 seconds via `/api/dashboard/stats`. |

Shared traits:

- **Common risk scale** for every module: `0-29 SAFE`, `30-69 SUSPICIOUS`, `70-100 DANGEROUS`.
- **Transparent scoring**: `final_score = round(0.65 * rule_score + 0.35 * (ml_probability * 100))` when a model is used; rule score directly otherwise. The ML probability is a model estimate, not a verified fraud probability.
- **Privacy-first**: messages and emails are analysed in memory only; uploaded APKs/images/videos get random temporary names and are deleted in a `finally` block right after analysis; only `check_type`, `risk_level`, `risk_score`, `created_at` are stored.
- **Security**: CSRF protection (Flask-WTF), per-route rate limiting (Flask-Limiter), strict Content Security Policy (no inline scripts/styles), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, upload type/size validation, friendly error pages that never expose tracebacks, secrets in `.env`.
- **Accessibility/responsiveness**: mobile navigation, skip link, keyboard-focus styles, reduced-motion support, no external fonts.

---

## Tech stack

- **Backend**: Python 3.12, Flask 3.1, Blueprints, Jinja2 templates
- **Security libraries**: Flask-WTF (CSRF), Flask-Limiter, python-dotenv
- **Database**: SQLite via Flask-SQLAlchemy 3.1 / SQLAlchemy 2.0
- **Machine learning**: scikit-learn 1.6.1 (RandomForestClassifier; TfidfVectorizer + LogisticRegression pipeline), joblib, pandas, NumPy
- **Media analysis**: OpenCV (headless), Pillow
- **APK static analysis**: Androguard
- **Frontend**: HTML5, CSS3 (custom dark navy theme), vanilla JavaScript, Chart.js 4 (loaded from jsDelivr CDN on the dashboard only)
- **Testing**: pytest

---

## Project structure

```
ScamShield/
├── app/
│   ├── __init__.py            # Flask app factory, extensions, CSP/security headers, error handlers
│   ├── routes.py              # All pages, six checker POST handlers, dashboard API
│   ├── scoring.py             # Common 0-100 risk scoring, thresholds, helpline constants
│   ├── database.py            # SQLAlchemy model, record_check(), get_dashboard_stats()
│   ├── modules/
│   │   ├── link_checker.py    # Module 1: URL rules + Random Forest
│   │   ├── message_checker.py # Module 2: scam message rules + TF-IDF/LogReg
│   │   ├── mail_checker.py    # Module 3: email header/sender spoofing + body rules
│   │   ├── loan_scanner.py    # Module 4: APK static analysis / permission scoring
│   │   ├── job_checker.py     # Module 5: fake job offer rules
│   │   └── deepfake_checker.py# Module 6: preliminary image/video forensics
│   ├── templates/             # base.html, index, about, error, _result partial, 7 module pages
│   └── static/
│       ├── css/style.css      # Complete theme (no inline styles anywhere)
│       └── js/
│           ├── main.js        # Mobile nav, form loading + duplicate-submit guard, char counters, background animations
│           └── dashboard.js   # Chart.js charts + 5-second polling of /api/dashboard/stats
├── utils/
│   ├── features.py            # URL parsing + the 20 features shared by train.py and link_checker
│   ├── validators.py          # Input/upload validation
│   └── ml_utils.py            # Cached joblib model loading + probability helper
├── datasets/
│   ├── demo_urls.csv          # 217 hand-written demo URLs (108 benign, 109 malicious)
│   ├── demo_messages.csv      # 104 hand-written demo messages (49 legitimate, 55 scam)
│   └── README.md              # How to use the demo data and the optional Kaggle dataset
├── models/                    # Trained artifacts generated by train.py (url_model.joblib, message_model.joblib + meta JSON)
├── database/                  # SQLite file scamshield.db (created automatically on first run)
├── uploads/                   # Temporary uploads only; files are deleted right after analysis
├── frontend/
│   ├── vercel.json            # Vercel reverse-proxy config + cold-start wake gate
│   └── __scamshield/          # Static wake assets served by Vercel while Render free tier starts
│       ├── wake.html          # Branded "Waking up ScamShield… Please wait." loading page
│       ├── wake.css           # Spinner, error state and responsive dark-theme styles
│       └── wake.js            # GET /healthz polling, safe retry/timeout, automatic continue
├── docs/
│   ├── PROJECT_REPORT.md      # Full academic project report
│   ├── ARCHITECTURE.md        # Architecture diagrams and request flows
│   ├── DATABASE_DESIGN.md     # Schema, DDL, example queries
│   ├── PRESENTATION_OUTLINE.md# Slide-by-slide PPT outline + demo script
│   ├── VIVA_QUESTIONS.md      # Likely viva questions with answers
│   └── legacy-frontend-placeholder.html # Old static placeholder, kept for reference only
├── tests/
│   ├── conftest.py            # Fixtures (temporary SQLite DB + uploads folder per test)
│   ├── test_scoring.py        # Thresholds, weighting, result structure
│   ├── test_modules.py        # Unit tests for all six checkers + validators + features
│   ├── test_routes.py         # HTTP tests: pages, forms, CSRF, rate limit, uploads, privacy, dashboard API
│   ├── test_deployment.py     # ProxyFix, production SECRET_KEY, cache headers, /healthz, vercel.json
│   ├── test_cold_start.py     # Wake gate routing, wake page, safe retry/timeout, no POST replay
│   └── js/
│       └── wake_controller.test.js # Node tests: loading, retry, timeout, error handling
├── train.py                   # Trains both ML models and saves them to models/
├── run.py                     # Entry point: starts the local server on 127.0.0.1:5000
├── requirements.txt           # Pinned dependencies (see Smart App Control note)
├── .env.example               # Template for environment variables
├── .env                       # Your local development secrets (never commit)
└── .gitignore
```

---

## Installation (Windows, PowerShell)

Python **3.12.10 (64-bit)** is installed on this laptop at
`C:\Users\bharg\AppData\Local\Programs\Python\Python312`. The project already has a
virtual environment in `.venv\` with all dependencies installed.

### If you are setting it up again from scratch

```powershell
cd "c:\Users\bharg\OneDrive\Desktop\ScamShield"

# 1. Create the virtual environment (only if .venv does not exist)
py -3.12 -m venv .venv

# 2. Install dependencies INSIDE the virtual environment only
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. Create your .env from the template and put a random SECRET_KEY in it
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
#    -> paste the printed value as SECRET_KEY in .env
```

> Tip: if `python` is not recognised in a new terminal, either activate the venv
> (`.\.venv\Scripts\Activate.ps1`) or call `.\.venv\Scripts\python.exe` directly.
> Every command in this README works with the direct path.

### Installed Python version and packages

- Python **3.12.10** (64-bit, per-user install, official python.org installer)
- pip 26.3.1 inside `.venv` with:

| Package | Version | Package | Version |
|---|---|---|---|
| Flask | 3.1.3 | scikit-learn | 1.6.1 |
| Werkzeug | 3.1.9 | pandas | 3.1.2 |
| Flask-WTF | 1.3.0 | numpy | 2.5.5 |
| WTForms | 3.3.2 | joblib | 1.6.0 |
| Flask-Limiter | 4.1.1 | opencv-python-headless | 4.14.0.94 |
| Flask-SQLAlchemy | 3.1.1 | Pillow | 12.3.0 |
| SQLAlchemy | 2.0.43 | androguard | 4.1.4 |
| python-dotenv | 1.2.4 | lxml | 5.3.0 |
| pytest | 9.2.0 | | |

### Smart App Control note

On this laptop, **Windows Smart App Control** (`VerifiedAndReputablePolicyState = 1`)
blocked some compiled extension (`.pyd`) files that ship inside the newest wheels of
a few packages, producing errors such as:

```
ImportError: DLL load failed while importing _isfinite:
An Application Control policy has blocked this file.
```

This happened with the newest `scikit-learn` (`_isfinite`, metrics extensions),
`SQLAlchemy` (`_result_cy`, `_row_cy`) and `lxml` (`sax`). **Do not disable Smart App
Control** (it is a useful Windows security feature). Instead, `requirements.txt` pins
widely-distributed releases whose compiled files are allowed on this machine:

```
scikit-learn==1.6.1
SQLAlchemy==2.0.43
lxml==5.3.0
```

With these versions all imports, ML training and OpenCV/Androguard/Pillow features were
verified working. If you ever reinstall packages and see the "Application Control policy
has blocked this file" message, keep the pinned versions above and install with
`.\.venv\Scripts\python.exe -m pip install -r requirements.txt`.

---

## Train the models (optional - pretrained models are already in `models/`)

```powershell
.\.venv\Scripts\python.exe train.py
```

This trains:

1. **Link Checker** - `RandomForestClassifier` (150 trees) on 20 URL features ->
   `models/url_model.joblib` + `models/url_model_meta.json`
2. **Message Checker** - `TfidfVectorizer (1,2-grams) + LogisticRegression` pipeline ->
   `models/message_model.joblib` + `models/message_model_meta.json`

By default it uses the small built-in demonstration datasets (`datasets/demo_urls.csv`,
`datasets/demo_messages.csv`). **Their test-split metrics are not real-world accuracy
claims** - the demo data is small and hand-written, so the models fit it almost perfectly.

### Using a real dataset (recommended for your report)

1. Download the Kaggle **Phishing Site URLs** dataset
   (`https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls`) and copy
   `phishing_site_urls.csv` into `datasets/`.
2. Run `.\.venv\Scripts\python.exe train.py` again. It auto-detects the CSV, cleans
   duplicates/invalid URLs, caps training at 120,000 rows and prints honest held-out
   test metrics. See `datasets/README.md` for details.

Other options: `python train.py --dataset datasets\phishing_site_urls.csv`,
`--skip-url`, `--skip-message`. Restart the app after training so the new models load.

---

## Run the application

```powershell
cd "c:\Users\bharg\OneDrive\Desktop\ScamShield"
.\.venv\Scripts\python.exe run.py
```

(or activate the venv first and simply run `python run.py`)

Then open: **http://127.0.0.1:5000/**

The server binds to `127.0.0.1` only (local machine). Stop it with `Ctrl+C`.
The SQLite database (`database/scamshield.db`) is created automatically on first run.

### `.env` variables

| Variable | Purpose | Default in `.env.example` |
|---|---|---|
| `SECRET_KEY` | Flask session + CSRF signing key. Use a long random value. | (generate one) |
| `FLASK_DEBUG` | `1` enables Flask debug/auto-reload for development; keep `0` for normal use | `0` |
| `PORT` | Local port | `5000` |
| `SESSION_COOKIE_SECURE` | Set to `1` only when serving over HTTPS | `0` |
| `APP_ENV` | `development` (default) or `production`; production requires a strong `SECRET_KEY` | `development` |
| `TRUST_PROXY` | `1` enables Werkzeug `ProxyFix` so `X-Forwarded-*` headers from Vercel/Render are trusted; keep `0` locally | `0` |
| `PROXY_FIX_X_FOR` | Trusted proxy hops for the client IP (`X-Forwarded-For`) | `2` |
| `PROXY_FIX_X_PROTO` | Trusted proxy hops for the scheme (`X-Forwarded-Proto`) | `1` |
| `PROXY_FIX_X_HOST` | Trusted proxy hops for the host (`X-Forwarded-Host`) | `1` |
| `PROXY_FIX_X_PORT` / `PROXY_FIX_X_PREFIX` | Trusted hops for port / path prefix (not needed for Vercel -> Render) | `0` / `0` |
| `ORIGIN_SECRET` | Shared proxy secret attached by Vercel as `x-origin-secret`. When set, Flask rejects requests without it (403). Required when `TRUST_PROXY=1` in production. Separate from `SECRET_KEY`. | (unset) |
| `PUBLIC_ORIGIN` | Canonical public origin (for example `https://scamshield-secure.vercel.app`). When set, Flask pins `request.host`/scheme to this origin before CSRF validation, so HTML forms work behind the Vercel -> Render proxy even though Render's `Host` header is `*.onrender.com`. | (unset) |

---

## Deployment: Vercel reverse proxy in front of the Render Flask backend

```
Visitor browser
   |  https://scamshield-secure.vercel.app/...   (the only domain users see)
   v
Vercel project (Root Directory: frontend/) -- catch-all route in frontend/vercel.json -->
   |  https://scamshield-nysa.onrender.com/...  (original path, query, method, headers and body forwarded)
   v
Render web service (gunicorn run:app) -> origin-secret check -> Flask app (ProxyFix trusts the documented hops)
```

- The browser only talks to `https://scamshield-secure.vercel.app`; no template, JS or CSS file contains the Render URL (a test asserts this).
- Then `frontend/vercel.json` falls through to one documented catch-all `routes` entry: `"src": "/(.*)"` -> `"dest": "https://scamshield-nysa.onrender.com/$1"`. The destination is a literal URL (no `${VAR}` interpolation); `$1` keeps the original path, Vercel forwards the query string, method, headers and body, and omitting `methods` makes the route match every HTTP method.
- The same catch-all route uses Vercel's documented `request.headers` transform to set `x-origin-secret: $ORIGIN_SECRET` on every proxied request (Vercel docs: "Restricting your origin to Vercel traffic"). `env` inside the transform is the documented whitelist for that value - it is not used to build the destination URL. The exact file passes Vercel's official schema at `https://openapi.vercel.sh/vercel.json` (the schema declares `env` on route transforms as "An array of environment variable names that should be replaced at runtime in the args value").
- `frontend/` contains `vercel.json` and the `__scamshield/` wake assets (`wake.html`, `wake.css`, `wake.js`). There is still **no `index.html`** in the deploy root: Vercel checks the filesystem before rewrites/routes, so a root `index.html` would hide the Flask app (the old static placeholder now lives in `docs/legacy-frontend-placeholder.html`). The wake assets live under the reserved `/__scamshield/` path so they cannot shadow normal routes, and a test asserts they contain no backend URL or secret.
- The `x-vercel-enable-rewrite-caching: 0` header stops Vercel's CDN from caching proxied pages. Flask also sends `Cache-Control: no-store` on HTML and JSON responses, because CSRF tokens and check results are private.

### Cold-start experience (Render free tier)

Render free web services sleep after inactivity and take roughly 30-60 seconds to wake, so Vercel serves a branded loading page for the first HTML navigation instead of leaving the visitor on a hanging request:

1. **Gate:** A route in `frontend/vercel.json` (after the static wake asset routes, before the catch-all) matches `GET`/`HEAD` requests that accept `text/html`, excluding `/__scamshield/`, `/healthz`, `/api/` and `/static/`, when the `scamshield_awake` cookie is missing. It serves the static `/__scamshield/wake.html` page with `Cache-Control: no-store`, the app's security headers and a strict CSP (`script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `form-action 'none'`).
2. **Loading page:** Shows the ScamShield brand, the message "Waking up ScamShield… Please wait.", an animated spinner, a polite live status line and (hidden until needed) an error panel with a "Try again" button. It has no forms, no inline scripts/styles and no external requests.
3. **Safe polling:** `wake.js` polls same-origin `GET /healthz` (`cache: "no-store"`, `credentials: "same-origin"`, `Accept: application/json`). Each attempt uses `AbortController` with a 20-second timeout; retries use escalating backoff (2.5 s base, capped at 5 s) and never overlap; an overall 120-second deadline stops polling and shows the error/retry panel. Non-200 responses, network errors and malformed payloads are treated as "not ready yet" and retried; only HTTP 200 with `{"status":"ok","service":"scamshield"}` counts as ready. Requests are sequential GETs only.
4. **Automatic continue:** On the first healthy response the controller sets `scamshield_awake=1` (`Path=/; Max-Age=600; SameSite=Lax`, plus `Secure` on HTTPS) and calls `window.location.replace(window.location.href)` on the original URL. The reload now carries the cookie, skips the gate and proxies to the already-awake Flask app. The 10-minute cookie lifetime matches Render's ~15-minute idle sleep window, so normal browsing goes straight to Flask.
5. **No duplicate POSTs:** The wake gate only matches `GET`/`HEAD`; POST/PUT/PATCH/DELETE requests always fall through to the catch-all and are proxied exactly once. The wake script never submits or replays forms (it only issues `GET /healthz`). Inside the Flask app, `main.js` also blocks duplicate submit events (calling `preventDefault()` on a second submit) and, after 6 seconds, overlays a branded "Waking up ScamShield… Please wait." notice that states the form was already submitted once and does not re-submit it; the overlay is cleared on `pageshow`.
6. **Security unchanged:** CSRF tokens, secure session cookies, `PUBLIC_ORIGIN` pinning, the origin-secret lock (the wake page's `/healthz` poll goes through the same catch-all transform) and all response headers are unchanged. No paid service, external uptime monitor or new environment variable is introduced.

### How ProxyFix trusts headers safely

- Locally `TRUST_PROXY=0` (default), so `ProxyFix` is not installed and forged `X-Forwarded-*` headers are ignored.
- On Render set `TRUST_PROXY=1`, `ORIGIN_SECRET` (same value as Vercel) and `PUBLIC_ORIGIN=https://scamshield-secure.vercel.app`. `ProxyFix` restores the visitor IP, scheme and host from the trusted proxy headers, and `PUBLIC_ORIGIN` then pins `request.host` and scheme to the public Vercel origin before Flask-WTF's CSRF check. This pinning matters because Render delivers `Host: scamshield-nysa.onrender.com` while the browser sends `Referer: https://scamshield-secure.vercel.app/...`; without a matching host, Flask-WTF rejects every POST with HTTP 400 "Form session expired". When `ORIGIN_SECRET` is configured, every route except `/healthz` rejects requests whose `x-origin-secret` header does not match (constant-time comparison, HTTP 403). Vercel's `set` transform replaces any visitor-supplied value, so direct requests to the `onrender.com` URL cannot inject `X-Forwarded-*` headers. Production startup fails if `TRUST_PROXY=1` without `ORIGIN_SECRET`.
- `/healthz` stays open without the secret so Render's health check works, but it returns **only** `{"status":"ok","service":"scamshield"}` unless the request carries the correct `x-origin-secret` (or the app is running locally/development). So a direct request to Render's `/healthz` never sees `scheme`, `host`, `client_ip`, `proxy_trusted`, `origin_locked`, `forwarded_for_entries` or the echoed `query` - even if the caller spoofs `X-Forwarded-*` headers or the query string.
- **Evidence for the hop counts (`x_for=2`, `x_proto=1`, `x_host=1`):** Vercel's request-header docs state that Vercel overwrites `X-Forwarded-For` with the single public IP of the visitor; Render's proxy keeps the incoming `X-Forwarded-For` and appends the connecting hop. Flask therefore receives two entries (`visitor, vercel-hop`) and `x_for=2` reads the second entry from the right - the visitor IP set by Vercel, never a leftmost client-supplied entry. `X-Forwarded-Proto` and `X-Forwarded-Host` each arrive as one value, hence `1`.
- **Verify on the live service (do not assume):** open `https://scamshield-secure.vercel.app/healthz?probe=1` and compare `client_ip` with your public IP shown by any "what is my IP" page; expect `forwarded_for_entries: 2`. If `client_ip` is a Vercel/Render address instead, tune `PROXY_FIX_X_FOR` on Render and redeploy. Also open `https://scamshield-nysa.onrender.com/` directly: it must return HTTP 403 (origin lock working), and `https://scamshield-nysa.onrender.com/healthz?probe=1` directly must return only `{"status":"ok","service":"scamshield"}` (no diagnostics leaked).
- If a header has fewer entries than the trusted hop count, Werkzeug ignores it and keeps the socket address, so an under-count never trusts extra data.
- Why it matters: Flask-WTF's CSRF check requires the HTTPS `Referer` host to match `request.host`, and secure session cookies need `request.is_secure` to be true behind a TLS-terminating proxy.

### Render settings (backend)

| Setting | Value |
|---|---|
| Service type | Web Service, repo `bhargav161104/ScamShield`, branch `main` |
| Runtime | Python 3.12 (`PYTHON_VERSION=3.12.10`) |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 run:app` |
| Health Check Path (optional) | `/healthz` |
| Do NOT set | `PORT` (Render injects it) |

Environment variables on Render:

| Key | Value | Notes |
|---|---|---|
| `SECRET_KEY` | 64-character random hex | Generate with `.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"`. Only on Render, never in Vercel or Git. Production startup fails if it is missing or shorter than 32 characters. |
| `APP_ENV` | `production` | Enforces the strong `SECRET_KEY` check (Render's own `RENDER` env var also triggers it). |
| `SESSION_COOKIE_SECURE` | `1` | Session cookie sent only over HTTPS. |
| `TRUST_PROXY` | `1` | Enables `ProxyFix` (requires `ORIGIN_SECRET` in production). |
| `ORIGIN_SECRET` | 64-character random hex | Generate a SECOND separate value the same way. Paste the same value into Vercel. Requests without Vercel's `x-origin-secret` header get 403. This is not the Flask `SECRET_KEY`. |
| `PUBLIC_ORIGIN` | `https://scamshield-secure.vercel.app` | Pins the request host and HTTPS scheme to the public Vercel origin before CSRF validation, so form POSTs succeed even though Render's `Host` header is `*.onrender.com`. |
| `PROXY_FIX_X_FOR` | `2` | Vercel-supplied visitor IP + Render-appended hop (confirm with `/healthz`). |
| `PROXY_FIX_X_PROTO` | `1` | |
| `PROXY_FIX_X_HOST` | `1` | |
| `FLASK_DEBUG` | `0` | Never run debug mode publicly. |

### Vercel settings (frontend reverse proxy)

| Setting | Value |
|---|---|
| Project | ScamShield Vercel project with domain `https://scamshield-secure.vercel.app` |
| Git repository | `bhargav161104/ScamShield`, branch `main` (if the existing Vercel project is connected to a different repo, either reconnect it to this repo or copy `frontend/vercel.json` to that repo's deploy root and remove its `index.html`/build output so it cannot shadow the proxy) |
| Root Directory | `frontend` |
| Framework Preset | `Other` |
| Build Command | (leave empty) |
| Output Directory | (leave empty) |
| Install Command | (leave empty) |
| Environment variable | `ORIGIN_SECRET = <same 64-character hex value as on Render>` (Production and Preview) |

Do **not** add `SECRET_KEY` or any other Flask secret to Vercel. `ORIGIN_SECRET` is a shared proxy-handshake value (not the Flask session key); it lives only in Vercel/Render server-side environment variables, is attached by Vercel on proxied requests, and is never placed in templates, JS or Git. There is no `RENDER_ORIGIN` variable anymore: the Render URL is fixed in `frontend/vercel.json`.

### Verify after deploying

1. Open `https://scamshield-secure.vercel.app/healthz?probe=1`. It should return JSON like:

```json
{"status":"ok","service":"scamshield","scheme":"https","host":"scamshield-secure.vercel.app","secure":true,"client_ip":"<your public IP>","proxy_trusted":true,"origin_locked":true,"forwarded_for_entries":2,"query":"probe=1"}
```

   - `scheme` must be `https`, `host` must be the Vercel domain, `secure` must be `true`, `origin_locked` must be `true` and `query` must be `probe=1` (proves path + query preservation).
   - `client_ip` should be your own public IP with `forwarded_for_entries: 2` (proves `x_for=2` matches the real chain). If `client_ip` is a Vercel/Render address, adjust `PROXY_FIX_X_FOR` on Render and redeploy. If `host` is not the Vercel domain, stop and check the proxy headers before using forms.
   - Open `https://scamshield-nysa.onrender.com/` directly: it must return HTTP 403 (origin lock working). Open `https://scamshield-nysa.onrender.com/healthz?probe=1` directly: it must return only `{"status":"ok","service":"scamshield"}` - no diagnostics or echoed query - even if you add forged `X-Forwarded-*` headers; the full diagnostics appear only through the Vercel domain where the route injects the secret.
2. Open `/`, `/link-checker` and `/dashboard`: pages must be the Flask app (dark cybersecurity theme), not the old static placeholder.
3. Submit the Link Checker form: the CSRF-protected POST must work through the Vercel domain (proves method + body + CSRF through the proxy).
4. Upload a file larger than 4.5 MB through the Vercel domain (see the upload-size note below).
5. Cold start: in a private window (or after clearing the `scamshield_awake` cookie) wait about 15 minutes for Render to sleep, then open `/link-checker`. The ScamShield wake page with the spinner and "Waking up ScamShield… Please wait." must appear, poll `/healthz`, and automatically reload the original page once the backend responds; after that the `scamshield_awake` cookie (10 minutes) skips the wake page. Submitting a form while the backend is slow must never submit twice.

### Vercel upload-size limitation

- Vercel Functions have a **4.5 MB request body limit** (HTTP 413 `FUNCTION_PAYLOAD_TOO_LARGE`). Higher limits need fluid compute, a Node/Python runtime, Performance 4 GB and `VERCEL_SUPPORT_LARGE_REQUEST_BODY=1`.
- ScamShield allows **40 MB per request** (`MAX_CONTENT_LENGTH`), with per-type limits of **10 MB images** and **25 MB videos/APKs**.
- The catch-all route in `frontend/vercel.json` is handled by Vercel's routing layer (an external route), not by a Vercel Function, so the 4.5 MB Function limit is not expected to apply. Vercel's documentation does not state a body-size figure for external routes, so the first real large upload through the Vercel domain is the authoritative test.
- If a >4.5 MB upload is rejected at the Vercel edge, lower the per-type limits in `app/routes.py` / the templates to below the observed limit, or upload from the Render URL directly (not recommended for the public UI).

### Cloud limitations to keep in mind

- Render free web services sleep after inactivity and cold-start in about 30-60 seconds. The first HTML visit after a pause shows the branded Vercel-served wake page, which polls `/healthz`, retries safely and continues automatically; visits within 10 minutes skip the wake page via the `scamshield_awake` cookie. Non-GET requests, `/healthz`, `/api/` and `/static/` never enter the wake gate.
- Render's free disk is ephemeral: `database/scamshield.db` and `uploads/` reset on every restart or redeploy, so dashboard totals are not permanent.
- Flask-Limiter uses in-memory storage (`memory://`): limits are per worker and reset on restart.

---

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Last run result: 166 passed** (about 16 seconds on this laptop, including the Node-based wake controller tests).

The wake controller behaviour tests run `tests/js/wake_controller.test.js` with Node.js. If `node` is not on `PATH`, set `NODE_BIN` to the Node executable before running pytest; otherwise that single Python test is skipped while the other cold-start tests still run.

What the test suite covers (each test uses its own temporary SQLite database and
uploads folder, never your real data):

- Risk thresholds (`29/30`, `69/70`), 65/35 weighting, clamping, helpline/report advice
- Link rules and features, brand impersonation, shorteners, IP hosts, official domains
- Message scam categories, negation handling ("Do not share this OTP" stays SAFE), task+payment combo
- Mail Checker: header/body parsing, brand impersonation in sender domain, display-name spoofing, Reply-To mismatch, credential/attachment rules, explicit sender override, validation
- Job offer fee/interview/salary/document logic, Gmail-only minor warning, salary formats
- Loan permissions, risky combinations, invalid APK rejection, manual permission parsing
- Deepfake image checks, metadata marker, corrupt image rejection, MP4 frame sampling
- All pages render (200), security headers, **no inline scripts/styles (CSP compliance)**
- CSRF: POST without token is rejected (400), POST with token succeeds
- Rate limiting returns 429 after the per-minute limit
- Upload limits (413 friendly page), invalid extensions/corrupt files
- Temp upload files are deleted after analysis (uploads folder stays empty)
- Message and email text are **not** stored in the database file and not echoed back
- Dashboard API returns real counts, `Cache-Control: no-store`, 7-day activity, latest checks
- Trained model artifacts and their metadata exist in `models/`
- Deployment: `ProxyFix` is off locally by default; with `TRUST_PROXY=1` it restores HTTPS, the Vercel host and the visitor IP; short `X-Forwarded-For` chains are ignored; client-supplied leading entries are not trusted; hop counts are configurable by env
- Public origin: `PUBLIC_ORIGIN` pins `request.host` and scheme to the configured Vercel origin even when Render's `Host` header is `*.onrender.com` and `ProxyFix` is off; CSRF-protected POSTs then succeed with the Vercel `Referer` while foreign `Referer` values still get HTTP 400; invalid `PUBLIC_ORIGIN` values fail startup
- Origin lock: requests without the Vercel `x-origin-secret` header get 403 (including forged `X-Forwarded-For`), `/healthz` stays open for health checks but returns only `status`/`service` to unauthenticated/direct callers (spoofed headers and query are not reflected), and production refuses to enable `TRUST_PROXY` without `ORIGIN_SECRET`; the secret never appears in responses
- CSRF POSTs and file uploads work through the trusted proxy and a foreign `Referer` is rejected; temp uploads are still deleted
- Production mode requires a strong `SECRET_KEY` (startup error if missing/weak) while local development still starts without one; the secret never appears in responses
- HTML/JSON responses send `Cache-Control: no-store`, static assets do not; `/healthz` returns diagnostics (including `origin_locked`, `forwarded_for_entries` and echoed `query`) only in local development or with the correct origin secret; production direct requests get only `status`/`service`
- `frontend/vercel.json` proxies every unmatched path to the literal `https://scamshield-nysa.onrender.com/$1` with no `${...}` interpolation, sets `x-origin-secret` via the documented transform, disables caching, has no `methods` restriction and contains no `secret_key`; the exact file validates against Vercel's official `vercel.json` schema; the `frontend/` root contains only `vercel.json` and the `__scamshield/` wake assets (no `index.html` to shadow the proxy); templates/static/wake assets never hardcode a backend URL
- Cold start: GET/HEAD HTML navigations without the `scamshield_awake` cookie are served the static wake page with `no-store` and strict CSP; the awake cookie skips the gate; POST requests never match the wake gate and go through the catch-all once; `/healthz`, `/api/` and `/static/` bypass the gate; the wake page shows the exact message, spinner, retry button, no forms and no inline scripts/styles; the wake controller (Node tests) covers loading, retry after 503/network failure without overlapping requests, per-request abort timeout, overall timeout with manual retry, malformed payload/JSON handling and cookie flags; `main.js` blocks duplicate submits and the slow-submit overlay contains no re-submission calls; CSRF settings, security headers and the catch-all origin-secret transform are preserved; `/healthz` polling needs no session and sets no cookie

A manual end-to-end check was also run against the real server on `http://127.0.0.1:5000`
(all pages, static assets, CSRF-protected form posts for every checker, dashboard API and
404 page: **45/45 checks passed**).

---

## How the risk score is calculated

All modules return the same dictionary:

```json
{
  "risk_level": "SAFE | SUSPICIOUS | DANGEROUS",
  "risk_score": 0,
  "reasons": ["..."],
  "recommendations": ["..."],
  "detection_method": ["..."],
  "details": { "...module-specific details..." }
}
```

- Rule-based analysis adds fixed, documented clue weights (clamped to 0-100).
- Link and Message checkers combine the rule score with the ML model's estimated
  probability for the "malicious/scam" class: `round(0.65 * rule + 0.35 * ml * 100)`.
- Thresholds: **SAFE 0-29**, **SUSPICIOUS 30-69**, **DANGEROUS 70-100**.
- DANGEROUS results automatically include the helpline (`1930`) and the reporting
  website (`https://cybercrime.gov.in/`) in recommendations and in the result UI.

Rule weights live in the module files as plain dictionaries/lists, so they are easy to
show and explain in a viva (e.g. `CATEGORY_RULES` in `message_checker.py`,
`PERMISSION_RISKS` / `RISKY_COMBINATIONS` in `loan_scanner.py`, `FAKE_JOB_PATTERNS` in
`job_checker.py`).

---

## Privacy and security design

| Concern | How ScamShield handles it |
|---|---|
| Message and email content | Analysed in memory only. Never written to the DB, never logged, never echoed back, and cleared from the form after a successful check. |
| Uploaded APK / image / video | Saved to `uploads/` with a random UUID name and **deleted in a `finally` block** immediately after analysis. Rejected files are never executed. |
| APK execution | **Static analysis only** - Androguard reads `AndroidManifest.xml`; nothing is installed or run. |
| Links | Parsed as text with `urllib.parse`; the app never makes a network request to the URL. |
| Database | Stores only `id`, `check_type`, `risk_level`, `risk_score`, `created_at` (UTC). |
| CSRF | Every POST form includes `csrf_token`; Flask-WTF verifies it (2-hour token lifetime). |
| XSS | Jinja autoescaping; JS inserts dynamic dashboard values with `textContent`; CSP `script-src 'self' https://cdn.jsdelivr.net` with no `unsafe-inline`. |
| SQL injection | Parameterised queries via SQLAlchemy ORM. |
| Abuse / DoS | Flask-Limiter per-route POST limits (30/min link, message, email, job; 20/min loan, deepfake), max request size 40 MB, image 10 MB, video/APK 25 MB, text length limits. |
| Headers | `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`. |
| Errors | Friendly error pages; technical details are logged server-side only, never shown to the user. |
| Secrets | `SECRET_KEY` in `.env` locally (git-ignored) and only in Render environment variables in production; `.env.example` and `frontend/vercel.json` contain no secret. Production startup fails without a >= 32-character key. |
| Cookies | `HttpOnly`, `SameSite=Lax`, `Secure` when `SESSION_COOKIE_SECURE=1`. |
| Reverse proxy | `ProxyFix` is disabled locally and enabled only with `TRUST_PROXY=1` on Render, trusting exactly the documented hop counts. An `x-origin-secret` header injected by Vercel and verified by Flask (constant-time) rejects direct requests, so client-supplied forwarding headers cannot be spoofed. |
| Caching | HTML and JSON responses send `Cache-Control: no-store`; Vercel rewrite caching is disabled, so CSRF tokens and check results are never cached by the CDN. |
| Cold-start wake page | Static Vercel page with strict CSP (`script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `form-action 'none'`), no forms, no inline code and no backend URL; it only polls same-origin `GET /healthz` and never resubmits a POST. |

---

## Known limitations (honest list)

1. **Screening only** - no result is proof. SAFE does not guarantee legitimacy; DANGEROUS can be a false positive.
2. **Demo ML models are small** - the bundled datasets have ~217 URLs and ~104 messages. Test-split metrics of 1.0 reflect overfitting on tiny hand-written data, not real-world accuracy. Train on a larger public dataset for meaningful evaluation.
3. **Deepfake Checker uses classical forensics**, not a deep neural detector. It can miss well-made deepfakes and can flag heavily edited or compressed genuine media. Video analysis samples at most 16 frames.
4. **APK analysis is permission/manifest based** - it does not inspect bytecode behaviour, network traffic or native libraries, and it cannot scan Play Store apps directly (you must provide the APK or the permission list).
5. **Rule vocabulary targets Indian English / common Indian scam patterns**; new scam wording, other languages and voice calls are not covered. There is no phone-number or UPI-ID reputation lookup.
6. **Mail Checker analyses only the text you paste** (headers and body) - it never connects to a mailbox, never fetches remote images or attachments, and does not verify SPF/DKIM/DMARC signatures cryptographically.
7. **No live threat feeds / external APIs** - the app runs fully offline (except the Chart.js CDN on the dashboard; the dashboard still updates cards/table if the CDN is blocked).
8. **Single shared dashboard** - dashboard statistics come from one SQLite file. Locally it is your own data; on Render's free plan the disk is ephemeral, so statistics reset on restarts/redeploys and are shared by all visitors. Local development still uses `127.0.0.1` and the Flask dev server; public deployment uses gunicorn behind the Vercel reverse proxy with HTTPS, secure cookies and ProxyFix (see the Deployment section).
9. **Rate limiting / CSRF storage is in-memory** - resets when the server restarts; on Render each worker keeps its own counters.
10. **`.env` contains a development secret** generated on this laptop; never copy it to Render. Generate a separate production `SECRET_KEY` in Render's environment variables.

---

## Manual actions remaining for you (the student)

- [ ] Generate your own `SECRET_KEY` in `.env` if you plan to demo on another machine (see Installation step 3).
- [ ] When you approve the deployment: set the Render environment variables from the Deployment table (with a freshly generated `SECRET_KEY` and a separate `ORIGIN_SECRET`), set the same `ORIGIN_SECRET` on Vercel, and confirm `/healthz?probe=1` through the Vercel domain shows `https`, the Vercel host, your public IP, `forwarded_for_entries: 2`, `origin_locked: true` and `query: "probe=1"`; direct access to the Render URL must return 403.
- [ ] Test one upload larger than 4.5 MB through the Vercel domain to confirm the external rewrite is not capped by Vercel's Function body limit.
- [ ] (Recommended for the report) Download the Kaggle **Phishing Site URLs** dataset, retrain with `train.py`, and record the real held-out metrics in your report.
- [ ] Open the app in your browser and do a short demo run: one input per module, then show the Live Dashboard updating.
- [ ] Test the Loan App Scanner with a real APK (e.g. an open-source APK you already have) and the Deepfake Checker with a real photo and a short MP4.
- [ ] Review `docs/PROJECT_REPORT.md` and fill in your roll number, college and guide details on the cover page (the name **Bhargav** is already filled in).
- [ ] Build your PPT using `docs/PRESENTATION_OUTLINE.md`, and prepare with `docs/VIVA_QUESTIONS.md`.
- [ ] Optionally delete `database/scamshield.db` right before your final demo so the dashboard starts clean (it is recreated automatically).

---

## Documentation

- [docs/PROJECT_REPORT.md](docs/PROJECT_REPORT.md) - complete academic report (abstract to references)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - diagrams, component responsibilities, request flows
- [docs/DATABASE_DESIGN.md](docs/DATABASE_DESIGN.md) - schema, DDL, example dashboard queries, retention rules
- [docs/PRESENTATION_OUTLINE.md](docs/PRESENTATION_OUTLINE.md) - slide-by-slide presentation outline and demo script
- [docs/VIVA_QUESTIONS.md](docs/VIVA_QUESTIONS.md) - viva questions with concise answers
- [datasets/README.md](datasets/README.md) - demo datasets and optional Kaggle dataset instructions

---

## Disclaimer

ScamShield is an educational academic project. It is not affiliated with any bank, government
agency or law-enforcement body. For real cyber fraud in India, call **1930** or file a
complaint at **https://cybercrime.gov.in/** immediately.
