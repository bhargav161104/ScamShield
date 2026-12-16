# ScamShield: AI-Based Cybercrime Detection and Awareness Website for India

**Final-Year Project Report**

| | |
|---|---|
| **Project Title** | ScamShield: AI-Based Cybercrime Detection and Awareness Website for India |
| **Submitted by** | Bhargav |
| **Roll Number** | _[Your Roll Number]_ |
| **Course / Branch** | _[e.g. B.Tech / BCA / MCA - Computer Science]_ |
| **College** | _[Your College Name]_ |
| **Guide** | _[Guide's Name and Designation]_ |
| **Academic Year** | 2026-27 |

> Add your college logo, department name and submission date on the final printed cover page.

---

## Declaration

I hereby declare that the project work titled **ScamShield: AI-Based Cybercrime Detection and Awareness Website for India** is my own work carried out under the guidance of my project guide. All external sources, libraries and datasets used are acknowledged in the References section. This project is an educational tool and is not affiliated with any bank, government agency or law-enforcement body.

Signature: ____________________  Date: ____________

## Acknowledgement

I sincerely thank my project guide for continuous support and feedback, and the Department of Computer Science for providing the laboratory facilities needed to complete this work.

---

## Abstract

Online fraud in India has grown rapidly: phishing links disguised as bank or UPI pages, fake KYC and "digital arrest" messages, phishing and spoofed emails, predatory loan apps, fraudulent job offers and AI-generated (deepfake) images and videos are now common. Most ordinary users cannot tell a genuine link, message, email or offer from a fraudulent one, and awareness material is often scattered and not interactive.

**ScamShield** is a locally hosted Flask web application that lets a user paste a suspicious link, a message, an email (with headers), a list of Android app permissions (or an APK file), a job offer, or upload an image/video, and immediately receives a **0-100 risk score**, the **reasons** behind it and **practical recommendations**. Every result uses one common risk scale: **SAFE (0-29)**, **SUSPICIOUS (30-69)** and **DANGEROUS (70-100)**. When a result is DANGEROUS, the tool displays emergency reporting guidance (Indian Cyber Crime Helpline **1930** and **https://cybercrime.gov.in/**). A seventh component, a **Live Cybersecurity Dashboard**, shows real statistics (totals, risk split, module split, 7-day activity and latest checks) computed from the local database and auto-refreshes every 5 seconds. The interface uses a cybersecurity / ethical-hacker themed animated background (canvas code rain, radar sweep, moving scan line, network constellation) that respects the strict Content Security Policy and `prefers-reduced-motion`.

The project combines **transparent rule-based scoring** with **two scikit-learn machine-learning models** trained by a reproducible script (`train.py`): a Random Forest classifier on 20 URL features for links, and a TF-IDF + Logistic Regression pipeline for messages. The final score is `round(0.65 * rule_score + 0.35 * ml_probability * 100)`. The **Mail Checker** is fully rule-based and reuses the Message Checker rules on the subject/body and the Link Checker rules on embedded URLs, adding email-specific header and sender checks (sender-domain brand impersonation, display-name spoofing, Reply-To mismatch, credential requests, dangerous attachments). For APKs, Androguard is used for **static** manifest/permission analysis (the app is never installed or executed). For images and videos, the Deepfake Checker performs preliminary forensic screening using metadata markers, compression/noise inconsistency and face-region comparison with OpenCV and Pillow - it is not a deep neural detector and this limitation is stated clearly in the UI and report.

Privacy and security are treated as first-class requirements: messages and emails are processed in memory and never stored or logged, uploaded files are saved with random names and deleted in a `finally` block right after analysis, and the database stores only check type, risk level, score and timestamp. The web layer applies CSRF tokens, per-route rate limits, a strict Content Security Policy without inline scripts/styles, upload type/size checks, security headers and friendly error pages.

The project is verified by **117 automated pytest tests** (all passing) and **45 end-to-end HTTP checks** against the running local server. The bundled ML models are trained on small hand-written demonstration datasets and their test-split metrics (1.0) are explicitly **not** real-world accuracy claims; the pipeline supports retraining on a public Kaggle phishing dataset for honest evaluation.

**Keywords:** cybercrime awareness, phishing detection, email spoofing detection, SMS scam detection, Android permission analysis, deepfake screening, machine learning, Flask, India, 1930 helpline.

---

## 1. Introduction

India is one of the largest digital-payment markets in the world, and UPI, net banking and instant messaging are used by hundreds of millions of people. This convenience has also created a large attack surface. Common fraud categories reported in India include:

- **Phishing links** that imitate bank, UPI or government websites (for example `sbi-kyc-update.online`).
- **Scam messages** such as fake KYC expiry, account-block threats, "digital arrest" calls, OTP theft, fake parcel fees, lottery prizes, task-based earning scams and investment fraud.
- **Phishing and spoofed emails** that imitate banks, UPI apps or government departments using look-alike sender domains, fake display names, mismatched Reply-To addresses, credential requests or dangerous attachments.
- **Predatory loan apps** distributed as APK files that demand contacts, SMS and call-log permissions and harass borrowers.
- **Fake job offers** that ask for registration or training fees, skip interviews or collect Aadhaar/PAN/bank details early.
- **Deepfakes and edited media** used for impersonation, fake news and fraud.

ScamShield is a **detection and awareness** website: it does not just say "safe" or "unsafe", it explains *why* a risk score was given and *what the user should do next*, including how to report fraud to the authorities.

## 2. Problem Statement

1. Existing cybercrime awareness material is mostly static text and images; users cannot test the specific link, message or offer they received.
2. Commercial antivirus and URL scanners are often paid, closed-source, English-centric and give a single verdict without explaining the indicators.
3. Android loan-app fraud is hard to detect from the Play Store alone, because predatory apps are often shared as APK files with dangerous permission combinations.
4. Deepfake detection is a technically difficult problem; ordinary users need at least a preliminary screening tool with an honest statement of its limits.
5. Many tools collect the submitted content on remote servers, which raises privacy concerns when the content contains personal or financial details.

**Problem statement:** Design and build a privacy-respecting, locally hosted, web-based screening tool for India-focused online fraud that analyses links, messages, emails, loan-app permissions/APKs, job offers and images/videos, returns an explainable 0-100 risk score with actionable guidance, and visualises real usage statistics on a live dashboard.

## 3. Objectives

1. Build a single Flask web application with a common **0-100 risk scoring framework** (SAFE / SUSPICIOUS / DANGEROUS) shared by all modules.
2. Implement **Link Checker** with transparent URL rules plus a Random Forest model on 20 URL features.
3. Implement **Message Checker** with India-focused scam category rules plus a TF-IDF + Logistic Regression model, including negation handling (for example "Do not share this OTP" must not be flagged as OTP theft).
4. Implement **Mail Checker** with rule-based email header and sender analysis (domain vs brand, display-name spoofing, Reply-To mismatch, credential requests, dangerous attachments) reusing the Message Checker and Link Checker rules.
5. Implement **Loan App Scanner** with Androguard-based **static** APK permission extraction and rule-based permission / combination risk scoring.
6. Implement **Job Offer Checker** with rule-based detection of fee requests, missing interviews, unrealistic salaries, document requests and other fake-offer patterns.
7. Implement **Deepfake Checker** as a preliminary, CPU-only forensic screening tool for JPG/PNG/MP4 files with an explicit disclaimer.
8. Implement a **Live Cybersecurity Dashboard** that reads real statistics from SQLite and refreshes automatically.
9. Enforce strong **privacy and web security**: no storage of user content, immediate deletion of uploads, CSRF, rate limiting, CSP, upload validation and safe error pages.
10. Train the ML models transparently with `train.py`, save them to `models/`, and document their data and metrics honestly.
11. Verify the system with an automated test suite and document limitations, installation and a demonstration script.

## 4. Existing Systems and Proposed System

| Aspect | Existing tools / approach | Proposed ScamShield |
|---|---|---|
| Availability | Mostly paid or online services | Free, open, runs offline on a laptop (`127.0.0.1`) |
| Scope | Usually one problem (e.g. only URL scanning) | Six checkers + dashboard in one site |
| Explanation | Single score/verdict | Risk score + reasons + recommendations + detected indicators |
| India focus | Generic, English-only rules | Indian banks/UPI brands (SBI, HDFC, PhonePe, Paytm...), KYC/Aadhaar/PAN, digital arrest, 1930 helpline |
| Loan apps | Requires app store listing | Static APK manifest analysis (never executes the APK) with permission-combination rules |
| Privacy | Uploads submitted to third-party servers | Content processed locally and never stored; only metadata saved |
| ML transparency | Proprietary model | `train.py` trains from CSV datasets; model metadata saved in JSON; dataset and metrics shown |
| Deepfake | High-end neural detectors (GPU, large datasets) | Honest **preliminary** forensic screening on CPU with clear disclaimer |

## 5. System Requirements

### 5.1 Hardware

- Any Windows 10/11 (64-bit) laptop with a dual-core CPU and 4 GB RAM (tested on the student's laptop, CPU-only, no GPU required).
- About 1 GB free disk space for the virtual environment (OpenCV, Androguard and scikit-learn are the largest dependencies).

### 5.2 Software (as installed and verified on this machine)

| Component | Version |
|---|---|
| Operating system | Windows 11 (64-bit) |
| Python | 3.12.10 (64-bit, per-user install) |
| Flask | 3.1.3 |
| Werkzeug | 3.1.9 |
| Flask-WTF / WTForms | 1.3.0 / 3.3.2 |
| Flask-Limiter | 4.1.1 |
| Flask-SQLAlchemy / SQLAlchemy | 3.1.1 / 2.0.43 |
| python-dotenv | 1.2.4 |
| scikit-learn | 1.6.1 |
| pandas / NumPy | 3.1.2 / 2.5.5 |
| joblib | 1.6.0 |
| opencv-python-headless | 4.14.0.94 |
| Pillow | 12.3.0 |
| androguard / lxml | 4.1.4 / 5.3.0 |
| pytest | 9.2.0 |
| Database | SQLite (bundled with Python) |
| Browser | Any modern browser; Chart.js 4.4.7 loads from jsDelivr CDN on the dashboard only |

**Note on Windows Smart App Control:** on the test laptop Smart App Control blocked certain compiled `.pyd` files in the newest wheels of scikit-learn, SQLAlchemy and lxml. Rather than disabling this OS security feature, `requirements.txt` pins `scikit-learn==1.6.1`, `SQLAlchemy==2.0.43` and `lxml==5.3.0`, whose compiled files run correctly.

## 6. System Architecture

### 6.1 High-level architecture

```
+-------------------------------------------------------------------+
|                        Browser (User)                             |
|   Jinja2 HTML pages + style.css + main.js + dashboard.js          |
|   (strict CSP: no inline scripts/styles; Chart.js on dashboard)   |
+------------------------------+------------------------------------+
                               | HTTP (localhost:5000, CSRF token)
================================ V ==================================
                     Flask Application (app/__init__.py)
   - App factory, config from .env, SQLAlchemy, CSRFProtect, Limiter
   - Security headers (CSP, X-Frame-Options, nosniff, ...)
   - Error handlers (400/404/413/429/500) -> friendly error.html
+---------------------+   +----------------------+   +--------------+
|  routes.py          |   |  scoring.py          |   | database.py  |
|  pages + POST       |-->|  build_result()      |-->| CheckRecord  |
|  checkers + API     |   |  0-100, thresholds   |   | dashboard    |
+---------------------+   +----------------------+   | statistics   |
            |                     ^                  +------+-------+
            v                     |                         |
+---------------------------------------------------+       v
|                  app/modules/                     |   SQLite
|  link_checker   message_checker   mail_checker    |   database/
|  loan_scanner   job_checker   deepfake_checker    |   scamshield.db
+------+----------------+---------------+-----------+
       |                |               |
       v                v               v
  utils/features.py  utils/ml_utils.py  Androguard / OpenCV / Pillow
  utils/validators.py (joblib cache)    (APK static read, media checks)
       |                |
       v                v
  models/url_model.joblib (RandomForest)      <- trained by train.py
  models/message_model.joblib (TF-IDF+LogReg) <- trained by train.py
```

### 6.2 Request flow for a checker form (for example Link Checker)

1. `GET /link-checker` renders the form with a CSRF token.
2. User submits `POST /link-checker` with the token; Flask-WTF validates the token, Flask-Limiter enforces 30 POSTs/minute.
3. `routes.py` validates the input with `utils/validators.py`; invalid input re-renders the page with HTTP 400 and a message (no DB record).
4. The module runs rule analysis, loads the cached ML model via `utils/ml_utils.py` (if present), computes the probability, combines scores with `combine_rule_and_ml()` and builds the standard result with `build_result()`.
5. `record_check(check_type, result)` stores only `check_type`, `risk_level`, `risk_score`, `created_at` (UTC).
6. The page re-renders with `_result.html` (score bar, risk badge, reasons, recommendations, helpline banner for DANGEROUS, detection methods, module-specific details).
7. For uploads (APK/image/video), the file is stored under `uploads/` with a random UUID name and removed in a `finally` block after analysis.

### 6.3 Component responsibilities

| File | Responsibility |
|---|---|
| `run.py` | Loads `.env`, creates the app, runs the local server on `127.0.0.1:${PORT}` |
| `app/__init__.py` | App factory, config, extensions, CSP/security headers, error handlers |
| `app/routes.py` | Blueprint `main`: 9 pages, 6 checker handlers, `/api/dashboard/stats`, upload helpers |
| `app/scoring.py` | Thresholds 30/70, `clamp_score`, `level_from_score`, `combine_rule_and_ml`, `build_result`, helpline constants |
| `app/database.py` | `CheckRecord` model, `record_check`, `get_dashboard_stats`, labels |
| `app/modules/*.py` | One file per checker; each exposes `analyze_*()` returning the standard result dict |
| `utils/features.py` | URL parsing, brand/domain lists, 20-feature extraction shared by training and runtime |
| `utils/validators.py` | URL, message, email, job, permission validation and upload constants |
| `utils/ml_utils.py` | Cached joblib loading and `positive_class_probability()` |
| `train.py` | Trains and saves both models + metadata JSON; supports Kaggle CSV |
| `app/templates/` | `base.html`, `index.html`, `_result.html`, 6 checker pages, `dashboard.html`, `about.html`, `error.html` |
| `app/static/` | `css/style.css`, `js/main.js` (mobile nav, counters, background animations), `js/dashboard.js` |

More diagrams (sequence diagrams, dashboard polling flow) are in [ARCHITECTURE.md](ARCHITECTURE.md).

## 7. Methodology and Module Design

### 7.1 Common risk scoring

- Each rule adds fixed points to a `rule_score` clamped to 0-100.
- ML combination (when a model exists): `final_score = round(0.65 * rule_score + 0.35 * (ml_probability * 100))`.
- Levels: **SAFE 0-29**, **SUSPICIOUS 30-69**, **DANGEROUS 70-100**.
- Every DANGEROUS result automatically receives the report advice (call 1930, complaint at cybercrime.gov.in) and a helpline banner in the UI.
- Every result has the same structure: `risk_level`, `risk_score`, `reasons`, `recommendations`, `detection_method`, `details` and optional `helpline` / `disclaimer`.

### 7.2 Module 1 - Link Checker (`app/modules/link_checker.py`, `utils/features.py`)

The URL is parsed as text only (never opened, no network request). Rule points:

| Rule | Points |
|---|---|
| No HTTPS | +10 (HTTPS adds 0 - it is not proof of safety) |
| Raw IP address host | +30 |
| Known URL shortener | +30 |
| URL longer than 100 / 75 characters | +15 / +10 |
| `@` symbol in the address part | +15 |
| Punycode (`xn--`) domain | +15 |
| Non-standard port | +6 |
| `//` inside the path | +6 |
| 3+ subdomains | +10 |
| Hyphen in domain (1 / 2+) | +6 / +10 |
| 3+ digits in domain | +8 |
| Suspicious TLD (`.xyz`, `.online`, `.top`, `.tk`, ...) | +12 |
| Underscore in host | +6 |
| Suspicious keywords (`kyc`, `login`, `verify`, `upi`, `refund`, ...) | +5 each, max +20 |
| Brand impersonation (e.g. `sbi` not on `sbi.co.in`) | +25 |
| Brand + action word (`sbi-kyc-update.online/login`) | +12 |

**20 ML features:** `url_length`, `domain_length`, `num_dots`, `num_hyphens`, `num_digits`, `num_subdomains`, `path_length`, `num_query_params`, `has_ip`, `uses_https`, `has_at_symbol`, `has_nonstandard_port`, `double_slash_in_path`, `suspicious_keyword_count`, `suspicious_tld`, `is_shortened`, `brand_in_non_official_domain`, `hyphen_in_domain`, `digits_in_domain`, `punycode_domain`. The same `extract_url_features()` function is used in `train.py` and at runtime.

**Brand list:** 30+ Indian and global brands mapped to their official registrable domains (SBI, HDFC, ICICI, Axis, Kotak, PNB, Paytm, PhonePe, Google Pay, Razorpay, Amazon, Flipkart, IRCTC, EPFO, UIDAI, Income Tax, Netflix, WhatsApp, India Post, Swiggy, Zomato...). Subdomain-aware registrable-domain logic handles `co.in`, `gov.in`, `ac.in`, `co.uk`, etc.

### 7.3 Module 2 - Message Checker (`app/modules/message_checker.py`)

Rule categories with fixed weights:

| Category | Points | Typical trigger |
|---|---|---|
| Digital arrest / fake police scam | 60 | "digital arrest", CBI, ED, customs, money laundering, arrest warrant, FIR |
| OTP theft attempt | 46 | "share/send/enter OTP/code" (negation-aware) |
| Fake KYC / Aadhaar update scam | 32 | KYC, re-KYC, eKYC, Aadhaar/PAN update |
| Fake lottery / prize scam | 32 | lottery, "you have won", lucky draw, prize claim |
| Task-based earning scam | 32 | part-time/task job, earn per task, Telegram, hotel review |
| Investment fraud | 32 | guaranteed/double returns, trading tips group, crypto profits |
| Fake customer care scam | 30 | customer care number, AnyDesk/TeamViewer, screen share |
| Bank account blocking threat | 28 | account blocked / suspended / frozen |
| Fake parcel / delivery scam | 28 | parcel held, customs duty, delivery fee |
| Suspicious payment request | 25 | pay Rs X, registration fee, scan QR, UPI ID, payment link |

Additional rules: **+15** when Task-based earning and Suspicious payment both match (classic task scam), **+8** urgency words, **+12** secrecy/pressure ("do not tell anyone", "stay on the call"), **+12** if the message contains a link whose own rule score is >= 30. The message's URLs are passed through the Link Checker rules and only the suspicious hosts are shown back.

**Negation handling:** `_match_without_negation` skips matches preceded by "not/never/don't" and matches that contain a negated action phrase ("not share", "never forward"), so a genuine bank SMS like "123456 is your OTP for login. Do not share this OTP with anyone." stays SAFE.

**ML model:** TF-IDF vectorizer (1-2 grams, sublinear TF, max 5000 features) + Logistic Regression in one scikit-learn Pipeline. Combined with rules using the 65/35 formula.

**Privacy:** message text is analysed in memory only, never logged or stored, and not echoed back after a successful check.

### 7.4 Module 3 - Mail Checker (`app/modules/mail_checker.py`)

Rule-based analysis of a pasted email (headers and body) plus an optional explicit sender address. No ML model is used; the rule score is the final score.

- `parse_email()` normalises line endings, parses the header block (including folded continuation lines) for `From`, `Reply-To`, `Subject`, `Return-Path`, `Received`, `Authentication-Results` and other known headers, handles `"Display Name" <address>` and stops at the first blank/non-header line; the rest becomes the body.
- The subject and body are passed through the Message Checker's `rule_analysis()` (10 scam categories, urgency, secrecy, task+payment combo, embedded link rules), so embedded URLs are scored with the Link Checker rules and only suspicious hosts are shown back.
- The explicit sender field, when given, overrides the parsed `From` address; the parsed display name is still used for spoofing checks.

Email-specific rules and points:

| Rule | Points |
|---|---|
| Sender domain is a free email provider (Gmail, Yahoo, Outlook, ...) | +6 |
| Punycode (`xn--`) sender domain | +15 |
| Sender domain uses a suspicious TLD (`.xyz`, `.online`, `.top`, `.tk`, ...) | +12 |
| Sender domain contains 2+ hyphens | +6 |
| Brand impersonation in sender domain (brand token not on its official domain) | +30 |
| Display name claims a brand (e.g. "HDFC Bank Customer Care") but domain is not official | +25 |
| Display name claims an authority ("income tax department", "cyber cell", "RBI", ...) on a non-government/non-official domain | +15 |
| Reply-To domain differs from the From domain | +15 |
| Unnegated request for password, PIN, CVV, OTP or card details (otherwise not already matched) | +20 |
| Dangerous attachment mention or macro-enabled file (`.exe`, `.scr`, `.apk`, `.zip`, `.rar`, `.docm`, `.xlsm`, `.ps1`, ...) | +15 |

Score is clamped to 0-100 and passed to the common `build_result()`. The result details show the parsed sender email/display name/domain, Reply-To, whether headers were found, rule score, matched scam categories, email-specific findings, suspicious link hosts, risky attachment mentions and a note that a low score does not guarantee a genuine email. Subject and body are **not** echoed back and the email text is never stored or logged.

### 7.5 Module 4 - Loan App Scanner (`app/modules/loan_scanner.py`)

Two input options: upload an APK (max 25 MB) or paste permissions manually.

- APK handling is strictly **static**: `zipfile` confirms it is an archive containing `AndroidManifest.xml`, then Androguard's `APK` class reads the package name, app name, min/target SDK and permissions. The APK is never installed or executed.
- Permissions are normalized (uppercase, `android.permission.` prefix removed, deduplicated).

Risky permission weights (points): `READ_SMS` 18; `RECEIVE_SMS` 15, `SEND_SMS` 15, `READ_CONTACTS` 15, `READ_CALL_LOG` 15, `SYSTEM_ALERT_WINDOW` 15; `WRITE_CALL_LOG` 12, `READ_PHONE_STATE` 12, `REQUEST_INSTALL_PACKAGES` 12; `WRITE_CONTACTS` 10, `PROCESS_OUTGOING_CALLS` 10, `ACCESS_FINE_LOCATION` 10, `CAMERA` 10, `RECORD_AUDIO` 10, `GET_ACCOUNTS` 10; `CALL_PHONE` 8; `ACCESS_COARSE_LOCATION` 5, `READ_EXTERNAL_STORAGE` 5, `WRITE_EXTERNAL_STORAGE` 5, `RECEIVE_BOOT_COMPLETED` 5; `QUERY_ALL_PACKAGES` 4; `READ_CALENDAR` 3.

Risky combinations: **Contacts + SMS + Call logs** +25; **Contacts + Location + SMS** +20; **SMS + Phone state** +15.

No ML model is used; the rule score is the final score. The result includes permission explanations, matched combinations and the note that permissions alone do not prove malice.

### 7.6 Module 5 - Job Offer Checker (`app/modules/job_checker.py`)

Rule-based analysis of the description plus form fields:

| Pattern | Points |
|---|---|
| Advance payment (registration/training/security/laptop fee, pay Rs X) | 35 |
| Payment requested checkbox (if not already counted) | 35 |
| No interview (text pattern / "no" in interview field) | 22 |
| Urgency or pressure ("immediate joining", "limited seats", "within 24 hours") | 12 |
| Personal documents requested (Aadhaar, PAN, bank details, OTP) / checkbox | 20 |
| Unrealistic salary (per-day pay, easy work high pay) or salary field above role ceiling | 18 / 15 |
| Fake government job (fee/WhatsApp + govt job, "direct government joining") | 15 |
| Fake agency ("100% job guarantee", ISO + fee) | 12 |
| WhatsApp/Telegram-only contact | 10 |
| Generic "portal/placement/registration" company name with payment words | 10 |
| Free email provider (Gmail/Yahoo/...) | 8 (minor warning only, explicitly not proof of fraud) |
| Odd email domain / missing or very short company name | 8 / 5 |

Salary parsing understands LPA/lakh (annual), monthly figures and `k`; ceilings are Rs 60,000/month for interns, Rs 80,000/month for fresher/data-entry roles and Rs 2,50,000/month otherwise. No ML model is used.

### 7.7 Module 6 - Deepfake Checker (`app/modules/deepfake_checker.py`)

Preliminary CPU-only screening, **not a neural deepfake detector**. Allowed: JPG/JPEG/PNG up to 10 MB; MP4 up to 25 MB.

Image checks and points:
- Editing/AI tool marker bytes in metadata (Adobe Photoshop/Lightroom, GIMP, Stable Diffusion, Midjourney, DALL-E, FaceApp, ComfyUI, Runway, "ai-generated", ...) **+25**.
- Compression (re-encoding) inconsistency: image re-saved as JPEG q=90 and absolute difference computed on a 32x32 grid; flagged when p95 > 15 and p95/median ratio > 4.0 **+16**.
- Noise inconsistency: high-pass Gaussian residual standard deviation on a coarse grid; flagged when p90 > 4.5 and p90/p10 ratio > 3.2 **+16**.
- Face-region vs background (OpenCV Haar cascade, largest face): noise ratio > 2.4 or < 0.4 **+18**; sharpness (Laplacian variance) mismatch > 4x or < 0.2x **+12**.
- Absence of EXIF is reported as a note only and adds no points.

Video checks (up to 16 evenly spaced frames, with sequential fallback): per-frame noise variation CV > 0.45 **+18**; local noise flagged in >= 50% of sampled frames **+15**; abrupt frame-to-frame jump (max MAE > 25 and > 3.5x median) **+14**; face/background noise mismatch in at least half of the face-checked frames **+18**.

Every deepfake result carries a visible disclaimer: it is a preliminary screening score, not proof.

### 7.8 Module 7 - Live Cybersecurity Dashboard (`/dashboard`, `/api/dashboard/stats`)

- Server-rendered initial statistics are embedded in a `data-stats` attribute of the dashboard container.
- `dashboard.js` draws three Chart.js charts: risk-level doughnut (SAFE/SUSPICIOUS/DANGEROUS), checks-per-module bar and 7-day activity bar.
- Every **5 seconds** the script fetches `/api/dashboard/stats` (`cache: "no-store"`) and updates the four stat cards, the latest-checks table (built with DOM APIs and `textContent` for XSS safety) and the charts, with a live status indicator.
- If the Chart.js CDN is unavailable, the charts are hidden gracefully and the cards/table still update.

## 8. Machine Learning Component

### 8.1 Training pipeline (`train.py`)

- **URL model:** `RandomForestClassifier(n_estimators=150)` on the 20 features from `utils/features.py`. Default data: `datasets/demo_urls.csv`. If a compatible CSV such as `phishing_site_urls.csv` (Kaggle "Phishing Site URLs") exists in `datasets/` or is passed with `--dataset`, it is used instead; rows are cleaned, duplicates dropped and training is capped at 120,000 rows.
- **Message model:** scikit-learn `Pipeline` of `TfidfVectorizer(ngram_range=(1,2), sublinear_tf=True, max_features=5000)` and `LogisticRegression(max_iter=1000)`, trained on `datasets/demo_messages.csv`.
- Split: 80% train / 20% test, stratified, fixed random seed. Metrics (accuracy, precision, recall, F1) and dataset details are written to `models/*_meta.json`.
- Artifacts: `models/url_model.joblib`, `models/url_model_meta.json`, `models/message_model.joblib`, `models/message_model_meta.json`. `utils/ml_utils.py` caches loaded artifacts in memory, so if a model file is missing the app still works with rules only (the detection-method tag shows that the model was not found).

### 8.2 Current results (honest disclosure)

| Model | Dataset | Valid rows | Train / Test | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Random Forest (URL) | `demo_urls.csv` (217 hand-written URLs: 108 benign, 109 malicious) | 217 | 173 / 44 | 1.00 | 1.00 | 1.00 | 1.00 |
| TF-IDF + Logistic Regression (Message) | `demo_messages.csv` (104 hand-written messages: 49 legitimate, 55 scam) | 104 | 78 / 26 | 1.00 | 1.00 | 1.00 | 1.00 |

**These numbers are NOT real-world accuracy claims.** The demonstration datasets are small and hand-written, so the models fit them almost perfectly. The metrics are recorded only to prove that the training and evaluation pipeline works. For a meaningful evaluation, retrain the URL model on the Kaggle Phishing Site URLs dataset and record the held-out metrics printed by `train.py`.

## 9. Database Design

SQLite file `database/scamshield.db`, created automatically on first run. Single table `check_records`:

| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY | Check ID shown as "Check #id" |
| `check_type` | VARCHAR(30) | NOT NULL, indexed | `link`, `message`, `email`, `loan_app`, `job_offer`, `deepfake` |
| `risk_level` | VARCHAR(20) | NOT NULL, indexed | `SAFE`, `SUSPICIOUS`, `DANGEROUS` |
| `risk_score` | INTEGER | NOT NULL | 0-100 |
| `created_at` | DATETIME | NOT NULL, indexed | UTC timestamp |

```sql
CREATE TABLE check_records (
    id INTEGER NOT NULL PRIMARY KEY,
    check_type VARCHAR(30) NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    risk_score INTEGER NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE INDEX ix_check_records_check_type ON check_records (check_type);
CREATE INDEX ix_check_records_risk_level ON check_records (risk_level);
CREATE INDEX ix_check_records_created_at ON check_records (created_at);
```

**No user content is stored**: no URLs, messages, filenames, APK names, images, emails or IP addresses. Dashboard statistics are computed with SQL aggregate queries (`COUNT`, `GROUP BY check_type/risk_level`, `GROUP BY date(created_at)` for the last 7 days, latest 10 ordered by `created_at DESC, id DESC`). See [DATABASE_DESIGN.md](DATABASE_DESIGN.md) for example queries and reset/retention notes.

## 10. Security and Privacy Implementation

| Threat / concern | Mitigation |
|---|---|
| Message / email confidentiality | In-memory analysis only; never logged or stored; not echoed back; form cleared after success; verified by automated tests that search the returned HTML and the raw SQLite file bytes for a unique phrase |
| Uploaded files | Random UUID filename, extension/size validation, deleted in a `finally` block; tested that `uploads/` is empty afterwards |
| Malicious APK | Static manifest read only with Androguard; never installed or executed; invalid archives rejected |
| Malicious / unknown links | Parsed as text with `urllib.parse`; the app never sends a request to the submitted URL |
| CSRF | Flask-WTF CSRFProtect; every POST form has a hidden token; 2-hour token lifetime; POST without token returns 400 "Form session expired" |
| XSS | Jinja2 autoescaping; dashboard JS uses `textContent`/DOM creation; strict CSP with no `unsafe-inline` or `unsafe-eval`; zero inline scripts/styles verified by tests |
| Clickjacking / MIME sniffing | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` |
| SQL injection | SQLAlchemy ORM parameterised queries |
| Abuse / DoS | Flask-Limiter: 30 POST/min for link/message/email/job, 20 POST/min for loan/deepfake; request body limit 40 MB; image 10 MB; video/APK 25 MB; text length limits; 429 friendly page |
| Information leakage | Friendly error pages for 400/404/413/429/500; technical details only in server logs |
| Secrets | `SECRET_KEY`, `PORT`, `FLASK_DEBUG`, `SESSION_COOKIE_SECURE` in `.env` (git-ignored); `.env.example` contains no real secret |
| Cookies | `HttpOnly`, `SameSite=Lax`, `Secure` optional via environment |

## 11. Testing and Results

### 11.1 Automated test suite (pytest)

Command: `.\\.venv\\Scripts\\python.exe -m pytest -q` - **result: 117 passed** (about 13 seconds). Each test uses an isolated temporary SQLite database and uploads folder.

| Test file | Focus | Examples |
|---|---|---|
| `tests/test_scoring.py` | Scoring framework | Thresholds 29/30 and 69/70, clamping, 65/35 weighting, helpline on DANGEROUS, default advice |
| `tests/test_modules.py` | All six checkers, validators, features | Valid/invalid URLs, brand impersonation, shortener, IP host; fake KYC/digital arrest/OTP-theft/task scam messages; legit OTP stays SAFE; email header/body parsing, brand impersonation, display-name spoofing, Reply-To mismatch, credential/attachment rules, explicit sender override; permission combinations; invalid/zip APK; fake vs genuine job offers; salary parsing; deepfake PNG/JPG/MP4/corrupt files; model artifact metadata |
| `tests/test_routes.py` | HTTP layer and security | All 9 pages 200; CSRF token presence; security headers and CSP; no inline scripts/styles; 404 page; checker POST flows (including phishing/genuine email and email validation); 5 invalid URL inputs; message/email privacy; DB column list; upload deletion; invalid extensions; CSRF reject/accept; rate limit 429; oversized upload 413; dashboard API shapes and counts |

### 11.2 End-to-end runtime verification

A temporary script started the real server (`run.py`, `FLASK_DEBUG=0`, port 5000) and executed **45 HTTP checks**, all passing: every page and static asset returned 200 with the right content type; security headers and CSP present; form POST without CSRF token rejected (400) and with token accepted; link/message/job/loan submissions returned expected risk levels; dashboard API counts increased after checks; 404 page friendly with no traceback.

### 11.3 Sample outputs (from actual runs)

| Module | Input (summary) | Level | Score |
|---|---|---|---|
| Link | `https://www.google.com` | SAFE | 0 |
| Link | `https://www.sbi.co.in/login` | SAFE | 7 |
| Link | `https://bit.ly/3xYzAbC` | SUSPICIOUS | 40 |
| Link | `https://secure-login-verify.xyz/account/update` | SUSPICIOUS | 62 |
| Link | `http://sbi-kyc-update.online/login` | DANGEROUS | 90 |
| Link | `http://phonepe-cashback-offer.xyz/upi-verify` | DANGEROUS | 93 |
| Message | "123456 is your OTP for login. Do not share this OTP with anyone." | SAFE | 9 |
| Message | Legitimate greeting / bank credit alert | SAFE | 8 / 14 |
| Message | "Share the OTP you received" | SUSPICIOUS | 45 |
| Message | Fake KYC: "SBI YONO account will be blocked today ... http://sbi-kyc-update.online/login" | DANGEROUS | 80 |
| Message | Digital arrest threat | DANGEROUS | 74 |
| Message | Task-based earning scam with deposit | DANGEROUS | 73 |
| Mail | Phishing "SBI" email from `sbi-kyc-update.online` with mismatched Reply-To and KYC link | DANGEROUS | 100 |
| Mail | Personal email from a Gmail address with no scam wording | SAFE | 6 |
| Mail | Official HDFC alert from `alerts@hdfcbank.com` | SAFE | 0 |
| Loan | `READ_CONTACTS, READ_SMS, READ_CALL_LOG` (manual) | DANGEROUS | 73 |
| Loan | `INTERNET, VIBRATE` | SAFE | 0 |
| Loan | `RECEIVE_SMS, SYSTEM_ALERT_WINDOW` | SUSPICIOUS | 30 |
| Job | Fake offer: fee + no interview + Aadhaar + Gmail + Rs 90,000/month data entry | DANGEROUS | 100 |
| Job | Genuine Infosys offer, Rs 8 LPA, company domain email | SAFE | 0 |
| Job | Genuine offer but Gmail recruiter | SAFE | 8 |
| Deepfake | Synthetic PNG gradient | SAFE | 0 |
| Deepfake | JPG with "Adobe Photoshop CS6" bytes appended | SAFE | 25 |
| Deepfake | Short MP4 | SAFE | 0 |

Scores may vary slightly if the models are retrained on different data.

## 12. Limitations

1. **Screening aid only** - results are not proof; SAFE does not guarantee legitimacy and DANGEROUS can be a false positive.
2. **Small demonstration ML datasets** - test metrics of 1.0 reflect overfitting on tiny data, not real-world accuracy.
3. **Deepfake Checker is classical forensics**, not a neural detector; it can miss good deepfakes and flag heavily edited or compressed genuine media. Videos are limited to 16 sampled frames.
4. **APK analysis is manifest/permission based** - no bytecode, network or native-library inspection; no direct Play Store scanning.
5. **Rule vocabulary is India-focused English**; new wording, other languages, voice calls and phone/UPI reputation lookups are not covered.
6. **Mail Checker only analyses the pasted text**; it does not connect to a mailbox, fetch remote images or attachments, or verify SPF/DKIM/DMARC signatures cryptographically. Its scoring is rule-based (no ML model).
7. **No live threat feeds or external APIs**; dashboard charts need the Chart.js CDN (cards/table degrade gracefully offline).
8. **Single-user local design** - Flask development server and `127.0.0.1` binding are not hardened for public internet deployment.
9. **Rate-limit and CSRF storage is in memory** and resets on restart.
10. **`.env` holds a development secret** generated on the student's laptop; regenerate before sharing or deploying.

## 13. Future Enhancements

- Retrain the URL model on the Kaggle Phishing Site URLs dataset and add a larger, labelled Indian SMS scam dataset.
- Add a deep-learning image/video forensics model (e.g. CNN trained on FaceForensics++), with GPU support, as an optional advanced mode.
- Add OCR for screenshots (a user uploads a screenshot of a WhatsApp message) and speech-to-text for scam call recordings.
- Multilingual message rules (Hindi, Marathi, Tamil, Telugu, Bengali) and transliterated (Hinglish) scam phrases.
- Permission-to-Play-Store lookup, APK certificate/signature checks and VirusTotal integration (optional, with user consent).
- Reverse image search integration and URL reputation APIs, clearly marked as online services.
- User accounts with encrypted history, admin dashboard, and export of statistics as CSV/PDF.
- Production deployment with Gunicorn/Waitress, HTTPS, secure cookies, persistent rate-limit storage and a shared database.

## 14. Conclusion

ScamShield successfully demonstrates an integrated, explainable and privacy-respecting approach to online-fraud awareness. By combining one common risk-scoring framework with six specialised checkers and a live statistics dashboard, the project lets an ordinary Indian user test real suspicious content and immediately understand the warning signs and the correct response, including reporting to the **1930** helpline and **cybercrime.gov.in**. The rule layers are fully transparent and the two ML models are reproducible via `train.py` with honest documentation of their data and metrics. The application passed 117 automated tests and 45 live-server checks, with strict CSP, CSRF, rate limiting and no storage of user content. While the deepfake and permission-based loan scanners are intentionally preliminary and the ML models need larger datasets for real-world evaluation, the project provides a solid, extensible foundation for a practical cybercrime-awareness platform.

## 15. References

1. Indian Cyber Crime Coordination Centre (I4C), Ministry of Home Affairs - National Cyber Crime Reporting Portal: https://cybercrime.gov.in/
2. Indian Cyber Crime Helpline **1930** (Department of Telecommunications / I4C).
3. Kaggle - "Phishing Site URLs" dataset by Tarun Tiwari: https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls
4. Flask documentation: https://flask.palletsprojects.com/
5. Flask-WTF documentation: https://flask-wtf.readthedocs.io/
6. Flask-Limiter documentation: https://flask-limiter.readthedocs.io/
7. Flask-SQLAlchemy documentation: https://flask-sqlalchemy.palletsprojects.com/
8. scikit-learn documentation - RandomForestClassifier, TfidfVectorizer, LogisticRegression: https://scikit-learn.org/
9. Androguard documentation: https://androguard.readthedocs.io/
10. OpenCV documentation: https://docs.opencv.org/
11. Pillow documentation: https://pillow.readthedocs.io/
12. Chart.js documentation: https://www.chartjs.org/docs/
13. OWASP Top 10 and Cheat Sheet Series (CSRF, Content Security Policy, XSS): https://owasp.org/
14. Reserve Bank of India - Digital Lending Guidelines (2022) and awareness on unauthorized lending apps: https://www.rbi.org.in/

---

## Appendix A - How to run

```powershell
cd "c:\Users\bharg\OneDrive\Desktop\ScamShield"
.\.venv\Scripts\python.exe run.py
# open http://127.0.0.1:5000/
```

Tests: `.\.venv\Scripts\python.exe -m pytest -q`  
Retrain models: `.\.venv\Scripts\python.exe train.py`

## Appendix B - Screenshot checklist for the report

Add these screenshots (take them from your own demo run):

1. Home page with the seven feature cards (and the ethical-hacker animated background).
2. Link Checker DANGEROUS result (score bar, reasons, helpline banner) with the details panel.
3. Message Checker DANGEROUS result (fake KYC or digital arrest).
4. Mail Checker DANGEROUS result showing sender domain, Reply-To mismatch, findings and matched categories.
5. Loan App Scanner result showing risky permissions table and the Contacts + SMS + Call logs combination.
6. Job Offer Checker DANGEROUS result with findings.
7. Deepfake Checker result with disclaimer and notes.
8. Live Dashboard with charts and latest-checks table.
9. DevTools Network tab showing security headers / CSRF token (optional, for the security section).
10. Terminal output of `pytest -q` showing "117 passed".
