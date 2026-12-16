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
│           ├── main.js        # Mobile nav, form loading, char counters, background animations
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
├── docs/
│   ├── PROJECT_REPORT.md      # Full academic project report
│   ├── ARCHITECTURE.md        # Architecture diagrams and request flows
│   ├── DATABASE_DESIGN.md     # Schema, DDL, example queries
│   ├── PRESENTATION_OUTLINE.md# Slide-by-slide PPT outline + demo script
│   └── VIVA_QUESTIONS.md      # Likely viva questions with answers
├── tests/
│   ├── conftest.py            # Fixtures (temporary SQLite DB + uploads folder per test)
│   ├── test_scoring.py        # Thresholds, weighting, result structure
│   ├── test_modules.py        # Unit tests for all six checkers + validators + features
│   └── test_routes.py         # HTTP tests: pages, forms, CSRF, rate limit, uploads, privacy, dashboard API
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

---

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

**Last run result: 117 passed** (about 13 seconds on this laptop).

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
| Secrets | `SECRET_KEY` in `.env` (git-ignored); `.env.example` has no real secret. |
| Cookies | `HttpOnly`, `SameSite=Lax`, `Secure` when `SESSION_COOKIE_SECURE=1`. |

---

## Known limitations (honest list)

1. **Screening only** - no result is proof. SAFE does not guarantee legitimacy; DANGEROUS can be a false positive.
2. **Demo ML models are small** - the bundled datasets have ~217 URLs and ~104 messages. Test-split metrics of 1.0 reflect overfitting on tiny hand-written data, not real-world accuracy. Train on a larger public dataset for meaningful evaluation.
3. **Deepfake Checker uses classical forensics**, not a deep neural detector. It can miss well-made deepfakes and can flag heavily edited or compressed genuine media. Video analysis samples at most 16 frames.
4. **APK analysis is permission/manifest based** - it does not inspect bytecode behaviour, network traffic or native libraries, and it cannot scan Play Store apps directly (you must provide the APK or the permission list).
5. **Rule vocabulary targets Indian English / common Indian scam patterns**; new scam wording, other languages and voice calls are not covered. There is no phone-number or UPI-ID reputation lookup.
6. **Mail Checker analyses only the text you paste** (headers and body) - it never connects to a mailbox, never fetches remote images or attachments, and does not verify SPF/DKIM/DMARC signatures cryptographically.
7. **No live threat feeds / external APIs** - the app runs fully offline (except the Chart.js CDN on the dashboard; the dashboard still updates cards/table if the CDN is blocked).
8. **Local single-user design** - dashboard statistics come from the local SQLite file and are not shared across users. `127.0.0.1` binding and the Flask development server are not hardened for public internet deployment; use a production WSGI server, HTTPS and secure cookies before any real deployment.
9. **Rate limiting / CSRF storage is in-memory** - resets when the server restarts (fine for local use).
10. **`.env` contains a development secret** generated on this laptop. Generate a new one before sharing the project or deploying anywhere.

---

## Manual actions remaining for you (the student)

- [ ] Generate your own `SECRET_KEY` in `.env` if you plan to demo on another machine (see Installation step 3).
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
