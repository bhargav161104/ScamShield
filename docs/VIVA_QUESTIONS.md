# ScamShield - Viva Questions and Answers

Concise, accurate answers for the most likely viva questions. Answers reflect exactly what is implemented in this codebase - no invented features.

---

## A. Basics and motivation

**1. What is ScamShield in one sentence?**
A locally hosted Flask web application that screens links, messages, emails, loan-app permissions/APKs, job offers and images/videos for fraud warning signs and returns an explainable 0-100 risk score with reasons, recommendations and reporting guidance (helpline 1930, cybercrime.gov.in).

**2. Why did you choose this project?**
Online financial fraud in India - phishing links, fake KYC/digital-arrest messages, phishing/spoofed emails, predatory loan apps and fake job offers - is widespread, and ordinary users lack an easy, explainable way to check the exact content they received. Existing scanners are often paid, closed and don't explain their verdict.

**3. Is this an "AI website" or does it detect AI-generated content?**
Both aspects exist: AI/ML is used for the Link Checker (Random Forest) and Message Checker (TF-IDF + Logistic Regression), and the Deepfake Checker screens images/videos for manipulation signs. However, the deepfake module is classical forensic screening (metadata, noise, compression, face region), not a deep neural detector, and the UI clearly says so.

**4. What is the common output format of every module?**
A dictionary built by `build_result()` in `app/scoring.py` containing `risk_level`, `risk_score` (0-100), `reasons`, `recommendations`, `detection_method`, plus module-specific `details`, and for DANGEROUS results a `helpline` dict (and `disclaimer` for deepfake results).

---

## B. Scoring and thresholds

**5. Explain your risk scoring.**
Rules add fixed documented points into a `rule_score` clamped to 0-100. If an ML model is available, the final score is `round(0.65 * rule_score + 0.35 * (ml_probability * 100))`. Thresholds: SAFE 0-29, SUSPICIOUS 30-69, DANGEROUS 70-100. Without a model, the rule score is used directly.

**6. Why 65% rules and 35% ML?**
Rules are transparent, predictable and work even without a model; the bundled ML models are trained on small demo data, so giving them a smaller weight avoids letting a weak model dominate the verdict. The weights are constants (`RULE_WEIGHT`, `ML_WEIGHT`) and can be changed.

**7. What happens when the result is DANGEROUS?**
`build_result()` automatically appends a report recommendation ("call Indian Cyber Crime Helpline: 1930 or file a complaint at https://cybercrime.gov.in/") and adds a `helpline` entry; the shared template `_result.html` shows a helpline banner.

**8. Why is HTTPS given 0 risk points when present (only no-HTTPS adds 10)?**
Because HTTPS only encrypts the connection - phishing sites can use HTTPS (free certificates) too. It is not proof of legitimacy, so the app notes it without treating it as positive safety evidence.

---

## C. Module 1 - Link Checker

**9. How does the Link Checker work?**
The URL is parsed as text with `urllib.parse` (never opened). `rule_analysis()` applies transparent point rules (no HTTPS +10, IP host +30, shortener +30, long URL, `@`, punycode, non-standard port, `//` in path, many subdomains, hyphens, digits, suspicious TLD +12, suspicious keywords up to +20, brand impersonation +25, brand + action word +12). `extract_url_features()` produces 20 numeric features, a Random Forest returns a probability, and `combine_rule_and_ml()` combines it with the rule score.

**10. What are the 20 features?**
`url_length`, `domain_length`, `num_dots`, `num_hyphens`, `num_digits`, `num_subdomains`, `path_length`, `num_query_params`, `has_ip`, `uses_https`, `has_at_symbol`, `has_nonstandard_port`, `double_slash_in_path`, `suspicious_keyword_count`, `suspicious_tld`, `is_shortened`, `brand_in_non_official_domain`, `hyphen_in_domain`, `digits_in_domain`, `punycode_domain`.

**11. How do you detect brand impersonation, e.g. a fake SBI site?**
`utils/features.py` maps 30+ brands (SBI, HDFC, ICICI, Paytm, PhonePe, Google Pay, IRCTC, UPI-adjacent brands, etc.) to their official registrable domains. `registrable_domain()` understands second-level suffixes such as `co.in`, `gov.in`, `ac.in`, `co.uk`. If a brand token appears in the host/path but the registrable domain is not in that brand's official set, it is impersonation (+25). `https://www.sbi.co.in/login` is correctly SAFE while `http://sbi-kyc-update.online/login` is DANGEROUS.

**12. Why not fetch the actual website or use WHOIS?**
Fetching unknown links from a student server has security and legal risk, needs internet, and exposes the checker to malicious content. ScamShield is offline and privacy-respecting; as a result it cannot see redirects or page content - a stated limitation.

---

## D. Module 2 - Message Checker

**13. How does the Message Checker work?**
`rule_analysis()` matches ten scam categories with fixed weights (digital arrest 60, OTP theft 46, fake KYC/Aadhaar 32, lottery 32, task scam 32, investment fraud 32, fake customer care 30, account-block threat 28, fake parcel 28, payment request 25), adds urgency (+8), secrecy/pressure (+12), task+payment combo (+15), and +12 if an embedded link has a link-rule score >= 30. A TF-IDF + Logistic Regression pipeline then gives an ML probability; scores are combined 65/35.

**14. How do you avoid flagging a genuine bank SMS that says "Do not share this OTP"?**
For the OTP theft category, `_match_without_negation()` is used. It skips a regex match if the 25 characters before it end with a negation word ("not", "never", "don't", "no one"...) or if the matched phrase itself contains a negated action ("not share", "never forward"...). A test asserts that "123456 is your OTP for login. Do not share this OTP with anyone." comes out SAFE.

**15. What is the privacy guarantee for messages?**
Messages are processed in memory only, never logged or written to the database, and the textarea is cleared after a successful check. An automated test submits a message with a unique marker phrase and verifies the phrase appears neither in the returned HTML nor in the raw bytes of the SQLite file.

**16. Why TF-IDF + Logistic Regression instead of a transformer?**
CPU-only laptop, tiny dataset, fast training and low memory; TF-IDF + Logistic Regression is strong for keyword/phrase scam patterns and fully explainable. The architecture allows swapping in a larger model later.

---

## E. Module 3 - Mail Checker

**17. How does the Mail Checker work?**
`parse_email()` normalises line endings and parses the header block (including folded continuation lines) for `From`, `Reply-To`, `Subject`, `Return-Path`, `Received`, `Authentication-Results` and other known headers, handles `"Display Name" <address>` and treats everything after the first blank/non-header line as the body. The subject and body are passed through the Message Checker's `rule_analysis()` (ten scam categories, urgency, secrecy, task+payment combo, embedded-link scoring via the Link Checker rules), so links and common scam wording are covered. Email-specific rules then add sender-domain points: free email provider +6, punycode +15, suspicious TLD +12, two or more hyphens +6, brand impersonation in the domain +30 (or display-name brand spoofing +25, or an authority phrase in the display name on a non-official domain +15), Reply-To domain differs from From +15, unnegated request for password/PIN/CVV/card details +20, and dangerous attachment mention (`.exe`, `.scr`, `.apk`, `.zip`, `.docm`, macros, ...) +15. No ML model is used; the clamped rule score is the final score.

**18. How do you detect a spoofed sender?**
The display name is untrusted, so the domain after `@` is checked against the same official brand-domain list used by the Link Checker (`utils/features.py::BRAND_OFFICIAL_DOMAINS` + `registrable_domain()`), which understands `co.in`, `gov.in` etc. If a brand token appears in the sender domain but the domain is not official, that is `sender_brand_impersonation` (+30); if the domain looks unrelated but the display name claims a brand (e.g. "HDFC Bank Customer Care" from `secure-mail.xyz`), that is `display_name_impersonation` (+25); authority phrases such as "Income Tax Department" or "Cyber Cell" on a non-government domain add +15. An explicit sender email typed by the user overrides the parsed `From` address for these checks, while the parsed display name is still used.

**19. What is the privacy guarantee and the limits of the Mail Checker?**
The email text is parsed and scored in memory only, never logged or written to the database, the form is cleared after a successful check, and the subject/body are not echoed back (the details panel shows only parsed sender/Reply-To metadata, findings and suspicious hosts). An automated test submits an email with a unique marker phrase and asserts it is absent from the returned HTML and raw SQLite bytes. Limits: it only analyses the pasted text - it never connects to a mailbox, never opens links, never downloads attachments, and does not cryptographically verify SPF/DKIM/DMARC signatures; scoring is rule-based (no ML model), so a low score is not proof of a genuine email.

---

## F. Module 4 - Loan App Scanner

**20. How is an APK analysed? Is it safe to upload an APK?**
Only **static** analysis: `zipfile` verifies it is an archive containing `AndroidManifest.xml`, then Androguard's `APK` class reads package name, app name, SDK versions and permissions. The file is never installed or executed, is saved with a random name in `uploads/`, and is deleted in a `finally` block after analysis (errors included).

**21. What permission combinations are most dangerous?**
`RISKY_COMBINATIONS`: Contacts + SMS + Call logs (+25), Contacts + Location + SMS (+20), SMS + Phone state (+15). Individual weights range from `READ_SMS` 18, `RECEIVE_SMS`/`READ_CONTACTS`/`READ_CALL_LOG`/`SYSTEM_ALERT_WINDOW` 15, down to `READ_CALENDAR` 3. These combinations match real predatory-lending harassment tactics (contacting the borrower's contacts).

**22. Why does the app say "permissions alone do not prove malice"?**
Genuine apps (e.g. dialers or messaging apps) may request SMS or contacts legitimately. The module shows explanations, combinations and recommendations (prefer RBI-regulated lenders from the Play Store) and includes a `PERMISSION_NOTE` stating this limitation.

**23. Can you paste permissions manually?**
Yes. `validate_permission_input()` + `parse_permissions_input()` accept comma/space/newline separated names, strips `android.permission.`, rejects malformed tokens and detects duplicates.

---

## G. Module 5 - Job Offer Checker

**24. What patterns identify a fake job offer?**
Advance payment (registration/training/security/laptop fee) +35, payment checkbox +35, no interview +22, personal documents (Aadhaar/PAN/bank/OTP) +20, unrealistic salary +18 (or +15 from salary field above role ceilings), fake government job +15, urgency +12, fake agency guarantee +12, WhatsApp/Telegram-only contact +10, generic portal/placement company name +10, free email +8, odd email/missing company +5-8.

**25. Is a Gmail recruiter treated as fraud?**
No. It adds only 8 points ("minor warning") and the explanation explicitly says many genuine small companies use free email. This fairness rule is enforced in `job_checker.py` and tested (Gmail-only genuine offer stays SAFE with a `free_email` finding).

**26. How is the salary field checked?**
`_salary_warning()` parses numbers, understands LPA/lakh (annual), monthly and `k`, converts annual to monthly, and applies ceilings: Rs 60,000/month for interns, Rs 80,000 for fresher/data-entry/typing, Rs 2,50,000 otherwise. Example: "Rs 8 LPA" for an engineer is fine; "Rs 9,00,000 per month" is flagged.

---

## H. Module 6 - Deepfake Checker

**27. How does the Deepfake Checker work?**
For images: scans raw file bytes for editing/AI tool markers (Photoshop, Lightroom, GIMP, Stable Diffusion, Midjourney, DALL-E, FaceApp, ComfyUI, Runway...) +25; re-encodes as JPEG q=90 and looks for regional compression-response inconsistency +16; computes high-pass noise on a coarse grid and flags strong variation +16; uses a Haar cascade face detector to compare face vs background noise (+18) and sharpness (+12). For MP4: samples up to 16 frames, checks noise variation between frames (+18), local noise inconsistency (+15), abrupt frame jumps (+14) and face/background mismatch (+18).

**28. Is your Deepfake Checker a real deepfake detector?**
No - it is a preliminary screening tool using classical image forensics on CPU, with no trained neural network. It can miss well-made deepfakes and can flag heavily edited or heavily compressed genuine media. This is stated in the module docstring, in every result (`disclaimer`) and in the report's limitations. Sample detections: synthetic PNG -> SAFE 0; JPG with "Adobe Photoshop CS6" bytes appended -> SAFE 25.

**29. Why limit videos to 16 frames?**
CPU and memory limits on a student laptop; sampling evenly spaced frames keeps analysis fast and bounded while still covering the video. The limit is a constant `MAX_VIDEO_FRAMES_TO_SAMPLE = 16`.

**30. What happens if someone uploads a text file renamed to `.jpg`?**
Pillow `verify()`/decode fails and the module raises `ValueError`, the route returns HTTP 400 with a friendly message, the temp file is deleted and no database record is created (tested).

---

## I. Machine learning and datasets

**31. What models did you train and on what data?**
`train.py` trains (1) a Random Forest classifier with 150 trees on the 20 URL features and (2) a scikit-learn Pipeline of `TfidfVectorizer(1,2-grams, sublinear, max 5000)` + `LogisticRegression` on messages. Default data: hand-written demo CSVs (`datasets/demo_urls.csv`, 217 rows; `datasets/demo_messages.csv`, 104 rows). It can auto-detect the Kaggle "Phishing Site URLs" CSV (`phishing_site_urls.csv`) for real URL training.

**32. Your model metrics show 1.0 accuracy. Is your model 100% accurate?**
No. Those numbers come from a held-out split of very small, hand-written demo datasets, so the models fit them almost perfectly. The metadata JSON, README and report explicitly say these are not real-world accuracy claims. For real evaluation the URL model should be retrained on the Kaggle dataset, which prints honest held-out metrics.

**33. How is the model loaded at runtime?**
`utils/ml_utils.py` loads `models/url_model.joblib` or `models/message_model.joblib` with joblib, caches the artifact in memory, and `positive_class_probability()` returns the probability of the positive (malicious/scam) class. If a model file is missing, the app still works using rules only and shows a "model not found" detection tag.

**34. Why is the same feature function used for training and runtime?**
To avoid training-serving skew: `utils/features.py::extract_url_features()` is imported by both `train.py` and `link_checker.py`, so the 20 features are always in the same order (`FEATURE_NAMES`).

---

## J. Database and dashboard

**35. What is stored in the database?**
One table `check_records` with only five columns: `id` (PK), `check_type`, `risk_level`, `risk_score`, `created_at` (UTC). No URLs, messages, email text, filenames or personal data. Indexes exist on `check_type`, `risk_level`, `created_at`.

**36. How does the dashboard update in real time?**
The server renders initial statistics into a `data-stats` attribute; `dashboard.js` draws three Chart.js charts and every 5 seconds fetches `/api/dashboard/stats` with `cache: "no-store"`, updating stat cards, the latest-checks table and chart data, plus a live status indicator. If the CDN is blocked, cards and table still update and the charts hide gracefully.

**37. Is the dashboard showing fake or sample data?**
No - all values come from SQL aggregate queries (`COUNT`, `GROUP BY`) on the local SQLite database via `get_dashboard_stats()`.

**38. Which SQL queries does the dashboard use?**
`COUNT(id)`, `GROUP BY risk_level`, `GROUP BY check_type`, `GROUP BY DATE(created_at)` with a `created_at >= start` filter for the last 7 days, and `ORDER BY created_at DESC, id DESC LIMIT 10` for the latest checks. All through SQLAlchemy ORM (parameterised).

---

## K. Security and privacy

**39. How do you prevent CSRF?**
Flask-WTF `CSRFProtect` is initialised in the app factory; every POST form includes a hidden `csrf_token` generated by Jinja (`{{ csrf_token() }}`); tokens are signed with `SECRET_KEY` and have a 2-hour lifetime (`WTF_CSRF_TIME_LIMIT = 2 * 60 * 60` seconds). A POST without a token returns HTTP 400 "Form session expired" (tested).

**40. How do you prevent XSS?**
Jinja2 autoescaping is always on; no `|safe` is used on user content; the dashboard JS creates table rows with `document.createElement` and `textContent` (never `innerHTML`); and a strict CSP with no `'unsafe-inline'`/`'unsafe-eval'` blocks inline scripts and inline styles. Tests assert no inline `<script>` or `style=` exists on any page.

**41. Explain your Content Security Policy.**
`default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`. Scripts only from our own files and jsDelivr (Chart.js on the dashboard); styles only from our stylesheet; no objects, no framing by other sites.

**42. How do you prevent SQL injection?**
All database access goes through SQLAlchemy ORM queries that use bound parameters; there is no string concatenation of user input into SQL.

**43. How do you handle malicious or huge uploads?**
Upload type is checked by extension and by actual parsing (Pillow verify, zip check for APK, OpenCV open for MP4); size is limited per type (image 10 MB, video/APK 25 MB) and the whole request is capped at 40 MB (`MAX_CONTENT_LENGTH`) via Flask, returning a friendly 413 page. Files are stored with random hex names, never executed, and deleted in a `finally` block.

**44. What about rate limiting?**
Flask-Limiter applies per-route POST limits: 30/minute for link, message, email and job checkers; 20/minute for loan and deepfake checkers. Excess requests receive HTTP 429 with a friendly error page. Storage is in-memory (`memory://`) which resets on restart - fine for local demo, noted as a limitation for production.

**45. How do you keep secrets safe?**
`SECRET_KEY`, `PORT`, `FLASK_DEBUG`, `SESSION_COOKIE_SECURE` live in `.env`, which is listed in `.gitignore`; `.env.example` contains only placeholders. The cookie is `HttpOnly` and `SameSite=Lax`, and `Secure` when `SESSION_COOKIE_SECURE=1` (HTTPS).

**46. Do you expose stack traces to users?**
No. Custom error handlers render friendly pages for 400/404/413/429 and a generic 500; exception details go only to the server log (`app.logger.exception`). Tests confirm the 404 page contains no "Traceback" or database path.

---

## L. Testing and engineering

**47. How did you test the project?**
117 pytest tests in three files: `test_scoring.py` (thresholds, weights, clamping, helpline), `test_modules.py` (unit tests for all six checkers, validators, features, model artifacts), `test_routes.py` (page rendering, CSRF, headers/CSP, inline script check, all checker POSTs, invalid inputs, uploads deletion, privacy, rate-limit 429, 413, dashboard API, error pages). Plus a 45-check live-server verification against `run.py`. All passed.

**48. How do tests isolate data?**
`tests/conftest.py` creates the app with a temporary SQLite file and temporary uploads folder per test (`tmp_path`), disables CSRF and rate limiting for normal tests, and provides separate fixtures (`csrf_app`, `rate_limited_app`) that enable them for security tests.

**49. Why did you pin old versions of scikit-learn, SQLAlchemy and lxml?**
On the student's Windows 11 laptop, Smart App Control blocked compiled `.pyd` files in the newest wheels ("An Application Control policy has blocked this file"). Instead of disabling Windows security, `requirements.txt` pins `scikit-learn==1.6.1`, `SQLAlchemy==2.0.43` and `lxml==5.3.0`, which run correctly.

**50. Why an app factory (`create_app`) and Blueprint?**
It separates configuration from code, makes testing easy (pass a test config dict), avoids circular imports and allows registering more blueprints later.

**51. Why were validators and features put in a separate `utils/` package?**
So they can be shared by `train.py` and the runtime modules and unit-tested without Flask. Keeping `app/modules/*` free of Flask imports makes them pure functions.

---

## M. Critical thinking

**52. What are the main limitations of ScamShield?**
Screening only (not proof); tiny demo ML data so metrics are not real-world; deepfake module is classical forensics, not neural; APK analysis is permission/manifest only (no runtime behaviour); Mail Checker is rule-based on pasted text only (no mailbox access, no attachment download, no cryptographic SPF/DKIM/DMARC verification); English/India-focused rule vocabulary; no live threat feeds, phone/UPI reputation or voice-call analysis; single-user local Flask server not hardened for public deployment; in-memory rate limit storage.

**53. How would you improve it for real-world use?**
Retrain on large public datasets (Kaggle Phishing Site URLs, labelled Indian SMS datasets); add Indian-language rules and OCR for screenshots; add a CNN deepfake detector with GPU; APK certificate/signature and bytecode checks; optional VirusTotal/URL-reputation APIs with consent; user accounts with encrypted history; deploy with Gunicorn/Waitress behind HTTPS with Redis-based rate limiting and a shared database.

**54. Suppose a user reports a real fraud - what does ScamShield tell them?**
For DANGEROUS results it shows the helpline banner and recommendation: call the Indian Cyber Crime Helpline **1930** and file a complaint at **https://cybercrime.gov.in/** immediately; for job/loan fraud it also advises contacting the bank and uninstalling/revoking permissions for suspicious apps. The About page and footer repeat this guidance.

**55. Did you copy any code or use external datasets?**
All application code was developed for this project. The built-in datasets are hand-written demonstration examples; the optional Kaggle dataset is only used if the student downloads it, and its source is recorded in the model metadata (`dataset`, `trained_on`). Libraries used are listed in References in the project report.
