# ScamShield - Presentation Outline and Demo Script

A ready-to-use outline for a 10-12 minute final-year project presentation (about 14 slides) plus a live demo script and tips for the viva. Suggested slide count can be reduced to 10 for shorter slots (merge slides 5-6 and 10-11).

---

## Slide 1 - Title Slide

- **Title:** ScamShield: AI-Based Cybercrime Detection and Awareness Website for India
- **Subtitle:** Final-Year Project Presentation
- Presented by: Bhargav
- Guide: _[Guide Name, Designation]_
- Department / College / Year

**Speaker notes:** One line: "ScamShield helps ordinary users check suspicious links, messages, emails, loan apps, job offers and images/videos and tells them what to do next."

---

## Slide 2 - The Problem

- Online fraud in India is rising: phishing links, fake KYC / "digital arrest" messages, phishing/spoofed emails, predatory loan apps, fake job offers, deepfakes.
- Existing awareness material is static; users cannot test the exact link or message they received.
- Paid/closed scanners give one verdict without explaining *why*, and upload user content to remote servers.
- **Gap:** an explainable, India-focused, privacy-respecting screening tool usable offline on a normal laptop.

**Visual idea:** 4-5 small screenshots/icons: a fake KYC SMS, a suspicious URL, a loan app permission list, a job offer with a "registration fee".

---

## Slide 3 - Objectives

- One common **0-100 risk scale** (SAFE 0-29, SUSPICIOUS 30-69, DANGEROUS 70-100) across all modules.
- Six specialised checkers + one live statistics dashboard.
- Transparent **rule-based scoring + ML assistance** (65% rules / 35% model estimate) where models exist.
- **Privacy-first:** no storage of user content; uploads deleted immediately.
- **Secure web app:** CSRF, rate limiting, strict CSP, upload validation.
- Honest about limits (deepfake screening is preliminary; demo ML metrics are not real-world accuracy).

---

## Slide 4 - Proposed System: Features at a Glance

| Module | Input | Core technique |
|---|---|---|
| Link Checker | URL text | URL rules + Random Forest on 20 features |
| Message Checker | SMS/WhatsApp text | India-focused scam rules (negation-aware) + TF-IDF/Logistic Regression |
| Mail Checker | Email headers + body (+ optional sender) | Rule-based: sender-domain brand impersonation, display-name spoofing, Reply-To mismatch, credential/attachment rules, reuses Message + Link rules |
| Loan App Scanner | APK file or permission list | Androguard static manifest read + permission/combination rules |
| Job Offer Checker | Offer details + checkboxes | Rule-based fake-job patterns |
| Deepfake Checker | JPG/PNG/MP4 | Classical forensic screening (metadata, noise, compression, face region) |
| Live Dashboard | - | Real SQLite statistics + Chart.js, auto-refresh every 5 s |

**Speaker notes:** Mention that every result shows the score, the reasons, recommendations and "Check #id".

---

## Slide 5 - Technology Stack

- **Backend:** Python 3.12, Flask 3.1 (app factory + Blueprint), Jinja2
- **Security:** Flask-WTF (CSRF), Flask-Limiter, python-dotenv, strict CSP + security headers
- **Database:** SQLite with Flask-SQLAlchemy 3.1 / SQLAlchemy 2.0
- **ML:** scikit-learn 1.6.1 (RandomForestClassifier; TfidfVectorizer + LogisticRegression), joblib, pandas, NumPy
- **Media & APK:** OpenCV (headless), Pillow, Androguard
- **Frontend:** HTML5, CSS3 (custom dark theme), vanilla JS, Chart.js 4
- **Testing:** pytest (117 automated tests)
- **Window note:** Smart App Control required pinning scikit-learn 1.6.1, SQLAlchemy 2.0.43, lxml 5.3.0 (no need to disable Windows security).

---

## Slide 6 - System Architecture

Use the block diagram from `docs/ARCHITECTURE.md` (Browser -> Flask app factory / middleware -> routes -> modules -> scoring -> database -> templates). Keep only 3 layers on the slide:

```
Browser (HTML/CSS/JS + Chart.js)
      |  HTTP (CSRF token, rate limit, CSP headers)
Flask (routes.py) --> Checker Modules --> scoring.py (0-100, 65/35)
      |                    |--> utils/features.py, ml_utils.py --> models/*.joblib
      |                    |--> Androguard / OpenCV / Pillow
      +--> database.py --> SQLite (metadata only)
```

**Speaker notes:** Explain app-factory + Blueprint layout, and that modules are pure functions returning a standard result dictionary - easy to test and extend.

---

## Slide 7 - How the Risk Score Works

- Rule checks add fixed, documented points (e.g. raw IP host +30, shortener +30, brand impersonation +25, digital-arrest message category +60).
- ML combination: `final = round(0.65 * rule_score + 0.35 * ml_probability * 100)`.
- If no model file exists, the rule score is used directly.
- Thresholds: **SAFE 0-29**, **SUSPICIOUS 30-69**, **DANGEROUS 70-100**.
- DANGEROUS results automatically add reporting guidance: **Helpline 1930** and **cybercrime.gov.in**.
- Example: `http://sbi-kyc-update.online/login` -> DANGEROUS **90** (no HTTPS 10 + hyphen 6 + suspicious TLD `.online` 12 + keywords `kyc`, `login`, `update` 15 + brand impersonation 25 + brand+action 12 + ML adjustment).

**Visual idea:** score bar mock from the UI (0 --- 29 | 30 --- 69 | 70 --- 100 with SAFE / SUSPICIOUS / DANGEROUS colours).

---

## Slide 8 - Machine Learning Component

- **URL model:** Random Forest (150 trees) on 20 URL features (length, dots, hyphens, digits, subdomains, IP host, HTTPS, `@`, port, keywords, TLD, shortener, brand impersonation, punycode...). The same `extract_url_features()` is used in training and runtime.
- **Message model:** scikit-learn Pipeline: TF-IDF (1-2 grams, max 5000) -> Logistic Regression.
- **Training script:** `train.py`, 80/20 stratified split, saves `models/*.joblib` + metadata JSON.
- **Honest disclosure:** demo datasets are small and hand-written (217 URLs, 104 messages), so test-split metrics are **1.0** - this shows the pipeline works, **not** real-world accuracy. The script auto-detects the Kaggle "Phishing Site URLs" CSV for meaningful evaluation.

**If asked "why not deep learning?":** CPU-only student laptop, small data, explainability, fast training; the architecture allows adding a neural model later.

---

## Slide 9 - Module Highlights (Mail, Loan, Job, Deepfake)

- **Mail Checker:** rule-based, no ML; parses headers/body (folded `From` lines, `"Name" <address>`, Reply-To); sender-domain brand impersonation (+30), display-name spoofing (+25), authority display name (+15), Reply-To mismatch (+15), suspicious TLD (+12), punycode (+15), credential request (+20), dangerous attachment (+15); subject/body passed through Message Checker rules and links through Link Checker rules; email text never stored or echoed.
- **Loan App Scanner:** static APK analysis only (never installed/executed); 23 risky permission weights; combinations like **Contacts + SMS + Call logs (+25)**; missing permission context is explained; invalid APKs rejected and temp files deleted.
- **Job Offer Checker:** advance fee (+35), no interview (+22), personal documents (+20), unrealistic salary (+18/15), fake government job (+15), WhatsApp/Telegram-only (+10). Free email (Gmail) is only a **minor +8 warning**, not proof of fraud.
- **Deepfake Checker:** metadata markers (Photoshop, Stable Diffusion, Midjourney... +25), compression inconsistency (+16), noise inconsistency (+16), face-vs-background noise/sharpness (+18/+12); MP4: up to 16 sampled frames, frame-noise variation, abrupt jumps. **Disclaimer shown: preliminary screening, not proof.**

---

## Slide 10 - Security and Privacy by Design

| Concern | What ScamShield does |
|---|---|
| Messages and emails | Analysed in memory; never stored or logged; not echoed back |
| Uploads | Random temp name, validated type/size, deleted in `finally` |
| APK | Static manifest read only - no execution |
| Links | Parsed as text - the server never visits them |
| Database | Only `check_type`, `risk_level`, `risk_score`, `created_at` |
| CSRF | Token on every POST (Flask-WTF); rejected without token |
| XSS | Autoescaping, `textContent` DOM updates, strict CSP without `unsafe-inline` |
| Rate limit | 30/min (link, message, email, job), 20/min (loan, deepfake) |
| Errors | Friendly pages, no tracebacks; secrets in `.env` |

---

## Slide 11 - Testing and Results

- **pytest:** `117 passed` in ~13 seconds (scoring, modules, routes, CSRF, rate limiting, uploads, privacy, dashboard API).
- **Live-server check:** temporary verification script hit `http://127.0.0.1:5000` with 45 checks - all passed (pages, assets, headers/CSP, CSRF reject/accept, all checkers, dashboard API, 404).
- **Sample detections:**
  - Link: `https://www.google.com` -> SAFE 0; `http://sbi-kyc-update.online/login` -> DANGEROUS 90
  - Message: genuine OTP advisory -> SAFE 9; fake KYC SMS -> DANGEROUS 80; digital arrest -> DANGEROUS 74
  - Mail: phishing "SBI" email from `sbi-kyc-update.online` with mismatched Reply-To -> DANGEROUS 100; personal Gmail -> SAFE 6; official HDFC alert -> SAFE 0
  - Loan: `READ_CONTACTS + READ_SMS + READ_CALL_LOG` -> DANGEROUS 73; `INTERNET, VIBRATE` -> SAFE 0
  - Job: fake fee/no-interview offer -> DANGEROUS 100; genuine Infosys 8 LPA -> SAFE 0
- **Privacy test:** unique phrase in a submitted message/email not found in HTML or raw SQLite bytes.

**Visual idea:** screenshot of terminal `117 passed` and the Dashboard page.

---

## Slide 12 - Live Demo (run during presentation, ~3-4 minutes)

See the demo script below. If time is short, do steps 2, 3, 4 and 8.

---

## Slide 13 - Limitations and Future Scope

**Limitations (state them confidently - honesty scores marks):**
1. Screening aid only - not proof; false positives/negatives possible.
2. Demo ML models are tiny -> metrics not real-world; retrain on Kaggle dataset.
3. Deepfake Checker uses classical forensics, not a neural detector; 16-frame video sampling.
4. APK analysis is manifest/permission-based (no runtime/bytecode).
5. Rule vocabulary targets Indian-English patterns; no voice calls, phone/UPI reputation or live threat feeds.
6. Local single-user app; Flask dev server not for public deployment.
7. Mail Checker only analyses pasted text - no mailbox connection, no attachment download, no cryptographic SPF/DKIM/DMARC verification.

**Future scope:** Kaggle/public dataset retraining, Indian-language rules, OCR for screenshots, CNN deepfake detector, Play Store/permission lookup, APK certificate checks, optional VirusTotal, user accounts with encrypted history, production deployment (HTTPS, WSGI, persistent rate-limit store).

---

## Slide 14 - Conclusion and Thank You

- ScamShield delivers an integrated, explainable, privacy-respecting cybercrime-awareness platform with six checkers + live dashboard.
- Verified by 117 automated tests + 45 live HTTP checks.
- Trained users get not only a score but reasons and the right action - including **1930** / **cybercrime.gov.in**.
- Thank you - Questions?

---

## Live Demo Script (about 3-4 minutes)

**Before the presentation**
- Open a terminal in the project folder and make sure the database is clean for a fresh dashboard:
  ```powershell
  cd "c:\Users\bharg\OneDrive\Desktop\ScamShield"
  Remove-Item database\scamshield.db -ErrorAction SilentlyContinue
  .\.venv\Scripts\python.exe run.py
  ```
- Open `http://127.0.0.1:5000/` in the browser. Also pre-open a second tab on `/deepfake-checker` if you plan a media upload.
- Do one full dry run. Keep copies of sample inputs handy (below).
- If internet is unavailable, the dashboard cards/table still work; charts need the Chart.js CDN.

**Step 1 - Home page (15 s).** Scroll through the seven feature cards and the "How it works" flow, and point out the animated cybersecurity background. Mention the disclaimer.

**Step 2 - Link Checker (45 s).**
- Try `https://www.google.com` -> SAFE 0.
- Then try `http://sbi-kyc-update.online/login` -> DANGEROUS 90. Point out: the score bar, the risk badge, the reasons list, the helpline banner (1930 / cybercrime.gov.in), and the details panel (host, rule score, ML probability, keywords).

**Step 3 - Message Checker (45 s).**
- Paste a genuine OTP message: "123456 is your OTP for login. Do not share this OTP with anyone." -> SAFE (explain the negation handling).
- Then paste:
  "Dear customer, your SBI YONO account will be blocked today. Complete your KYC immediately by clicking http://sbi-kyc-update.online/login and update your details." -> DANGEROUS. Point out categories matched and that the message box is cleared afterwards (privacy).

**Step 4 - Mail Checker (45 s).**
- Paste a phishing email:
  ```
  From: "SBI Customer Care" <alerts@sbi-kyc-update.online>
  Reply-To: recovery.team@gmail.com
  Subject: Urgent: Your account will be blocked today

  Dear Customer, your SBI YONO account will be blocked today because your KYC is incomplete. Complete your KYC immediately by clicking http://sbi-kyc-update.online/login and enter your net banking password and debit card PIN to verify your account.
  ```
  -> DANGEROUS 100. Point out the sender domain, Reply-To mismatch, email-specific findings, matched categories and suspicious link host.
- Then paste a normal personal email -> SAFE (only a minor +6 free-email-sender note). Note that the form is cleared afterwards and the email is never stored.

**Step 5 - Loan App Scanner (35 s).**
- Paste permissions: `READ_CONTACTS, READ_SMS, READ_CALL_LOG` -> DANGEROUS 73. Highlight the "Contacts + SMS + Call logs" combination reason and the permission table.
- (Optional) Try `INTERNET, VIBRATE` -> SAFE 0.
- Mention that an APK upload does the same via Androguard without executing the file.

**Step 6 - Job Offer Checker (35 s).**
- Paste description: "Congratulations! You are selected for a work from home data entry job. Earn Rs 3000 per day. Pay registration fee of Rs 1500 to confirm your seat. No interview required. Send your Aadhaar card and bank details immediately."
- Recruiter email `hrjobs2024@gmail.com`, salary `Rs 90,000 per month`, interview = No, tick Payment requested and Documents requested -> DANGEROUS 100. Point out findings list and recommendations.

**Step 7 - Deepfake Checker (25 s).**
- Upload a normal photo (JPG) -> note the disclaimer, file details, checks performed and notes. Explain honestly that it is preliminary screening, not an AI detector.

**Step 8 - Live Dashboard (30 s).**
- Open `/dashboard` (or it updates live in another tab). Show total checks, risk split, module bar chart, 7-day activity and latest checks table. Note it refreshes every 5 seconds with real SQLite data and only metadata is stored.

**Step 9 - Security mention (15 s, optional).**
- Press F12 -> Network -> reload and show response headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`). Mention CSRF tokens in form HTML.

**If something fails during demo**
- Keep calm; refresh the page once. If the server stopped, restart `.\.venv\Scripts\python.exe run.py`.
- You can always show the `pytest` output and the dashboard as a fallback.

---

## Short 5-minute version

Slides: 1, 2, 4, 6, 7, 8, 10, 11, 13, 14 (skip or merge the rest). Demo steps: 2, 3, 4, 8.

## Tips for slide design

- Dark navy background matches the app theme (background `#07101f`, accent blue `#3fa9ff`, teal `#26e0b0`, risk colours green `#2fbf71`, amber `#f5a623`, red `#ff4d5e`).
- Maximum 6 bullet points per slide; put screenshots of the actual app on slides 4, 9 and 11.
- Keep a backup PDF of slides and a screen recording of the demo in case of technical issues.
- Never claim the demo ML metrics as real-world accuracy; say "pipeline validation on a small demonstration dataset".
