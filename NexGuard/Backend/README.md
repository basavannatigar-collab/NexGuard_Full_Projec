# NexGuard

NexGuard is a Flask and SQLite security-analysis prototype. It accepts files, APKs, URLs, QR images, and text-only cyber-incident complaint drafts, reports per-engine coverage and evidence, reads files only for static analysis (never executing or installing them), and never visits submitted URLs or QR links.

## Run on Windows

From the project’s `NexGuard` folder, refresh the URL threat feeds once before your first URL scans. The updater uses Python’s standard library:

```powershell
py -3.12 .\Backend\feeds\update_feeds.py
```

If the virtual environment already exists, this also works:

```powershell
.\Backend\venv\Scripts\python.exe .\Backend\feeds\update_feeds.py
```

Then start the server:

```powershell
.\start_nexguard.bat
```

To run the optional local scan-history demonstration after the current backend is ready, run this from `NexGuard/Backend`:

```powershell
.\venv\Scripts\python.exe .\scripts\seed_scan_history.py
```

It accepts only a loopback backend, asks for the account password in a hidden terminal prompt, and confirms the account is `basavannatigar@gmail.com` before scanning. It submits URLs only to NexGuard's local scanner (never opens or resolves them), disables external lookups, generates harmless local files/QR images, and writes `docs/SCAN_HISTORY_EVIDENCE.md` only after checking the authenticated history. The run takes several minutes to stay within local rate limits. Do not paste passwords or OTPs into chat or commit generated history evidence.

On first launch, the batch file creates the Python 3.12 virtual environment and installs the requirements. It starts the backend and opens `http://127.0.0.1:8000/`. Keep the server window open while using NexGuard. Run `stop_nexguard.bat` to stop it.

Use the backend-served `http://127.0.0.1:8000/` page for same-origin access. If you serve `Frontend/index.html` from another local origin, set `ALLOWED_ORIGIN` to that exact origin before starting the backend and use `?api=http://127.0.0.1:8000` if needed. Cross-origin access is disabled by default.

The feed updater prints an OK or FAIL line for each feed. It replaces the current blocklist only if at least one feed succeeds. The server reloads the blocklist after its file changes and warns at startup if it is missing or over seven days old. If the update fails, an existing blocklist is preserved.

## Environment variables

Set variables in PowerShell before starting the server. For example:

```powershell
$env:SECRET_KEY = "replace-with-a-long-random-secret"
.\start_nexguard.bat
```

`SECRET_KEY` has a random development fallback; set a stable random value for deployment so sessions survive restarts. `SESSION_COOKIE_SECURE=true` enables the Secure cookie flag for HTTPS deployments; leave it unset for local HTTP. `DEBUG=1` uses Flask’s development server instead of Waitress. `HOST` defaults to `127.0.0.1`. Debug mode alone never returns password-reset OTPs in API responses.

When `NEXGUARD_DEPLOYMENT_MODE=production` (or `VERCEL=1`, `NODE_ENV=production`, or `FLASK_ENV=production` is set), startup fails closed unless `SECRET_KEY` is at least 32 characters and secure session cookies are enabled. `DEBUG=1` or `FLASK_DEBUG=1` is rejected in production, and the launch script uses the parsed boolean so `DEBUG=0` does not start Flask’s development server. If persistence is enabled, SMTP credentials are required for account recovery, and complaint storage requires a 32-character admin token unless complaint storage is explicitly disabled. Set `NEXGUARD_PERSISTENCE_MODE=none` to disable accounts and complaint/support persistence when those services are not configured.

Other optional settings:

| Variable | Purpose / default |
|---|---|
| `GSB_API_KEY` | Enables Google Safe Browsing lookups; unset by default. |
| `PHISHTANK_API_KEY`, `PHISHTANK_USER_AGENT` | Enables PhishTank URL lookups; unset by default. User opt-in is required before NexGuard sends a URL to external providers. |
| `MALWAREBAZAAR_AUTH_KEY` | Enables optional MalwareBazaar SHA-256 reputation lookups. User opt-in is required; only the hash is sent, never file bytes. |
| `ABUSECH_AUTH_KEY` | Optional Auth-Key header passed to abuse.ch feeds in `feeds/update_feeds.py`. |
| `NEXGUARD_DB` | SQLite file path; defaults to `Backend/nexguard.db`. |
| `NEXGUARD_BLOCKLIST` | URL blocklist path; defaults to `Backend/feeds/blocklist.txt`. |
| `ALLOWED_ORIGIN` | Optional exact origin for a separately hosted frontend (for example `http://127.0.0.1:5500`). Cross-origin access is disabled unless explicitly configured. |
| `NEXGUARD_ADMIN_TOKEN` | Long random secret required by the staff complaint-list and status-update API (at least 32 characters in production). Never expose it to the browser. |
| `NEXGUARD_MAX_UPLOAD_MB` | Conservative local file/APK upload cap in MiB (`50` default, `100` hard configurable ceiling; `0` disables uploads). Browser QR decoding uses an independent 8 MB client-side limit; the hosted API rejects QR image bodies. Hardware memory, disk, and scan-time limits still apply. |
| `FILE_CACHE_HOURS` | File-result cache duration; default `168` hours. |
| `FILE_EXTERNAL_CACHE_HOURS` | Opt-in file-hash reputation cache duration; default `24` hours. |
| `URL_CACHE_HOURS` | URL-result cache duration; default `24` hours. |
| `ARCHIVE_MAX_ENTRIES`, `ARCHIVE_MAX_UNCOMPRESSED_MB`, `ARCHIVE_MAX_RATIO`, `ARCHIVE_MAX_DEPTH`, `ARCHIVE_SCAN_SECONDS`, `ARCHIVE_NESTED_MAX_MB` | Bounded archive inspection caps (`2000` entries, `2048` MB uncompressed, `100` ratio, depth `2`, `5.0`s budget, `16` MB nested buffer). Archives exceeding limits stop deep YARA/APK scans. |
| `SMTP_USER`, `SMTP_APP` | Gmail sender and Google App Password for password reset, registration verification, account deletion verification, and operator notifications. Set `SMTP_USER=nexguardworkspace@gmail.com`. `SMTP_APP` is the 16-character Google App Password, not the normal Gmail password. Copy `Backend/.env.example` to `Backend/.env`; never commit `.env` or put credentials in frontend files. |
| `SMTP_PORT`, `MAIL_FROM_NAME`, `SMTP_NOTIFY_TO` | SMTP port defaults to `587` using STARTTLS; display name defaults to `NexGuard`; notification inbox defaults to `nexguardworkspace@gmail.com`. Set `SMTP_NOTIFY_TO` to the operator mailbox that receives support and complaint copies; this is not the submitter's email. |
| `MAIL_DEV_OTP` | Disabled by default. OTPs are returned only for the existing password-reset development flow when `MAIL_DEV_OTP=1`, local deployment mode is active, the request is loopback, and no production markers are set. It never exposes registration or deletion codes. Never enable it publicly. |

Support and complaint submissions are saved first in SQLite, then a bounded SMTP attempt is made during the request so the API can accurately report `email_delivery: sent` or `failed`. A mail failure does not undo the saved submission. Complaint email copies include the complaint reference and user-provided incident fields, but never include the one-time tracking token or its hash. The submitter still reviews and files any official report themselves. SMTP uses a 15-second connection timeout; slow Gmail may therefore delay a submission response.

## API routes

All errors use JSON shaped like `{"error": "friendly message", "error_code": "MACHINE_CODE", "diagnostics_id": "NGD-..."}` (with optional `next_action` / `next_actions`). The health response reports engine readiness and URL blocklist count and age; it does not include local filesystem paths.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/` | Serve the frontend. |
| `GET` | `/config.js` | Configure the frontend to use the current origin. |
| `GET` | `/<path:filename>` | Serve frontend static assets such as CSS, JavaScript, and images. |
| `GET` | `/api/health` | Server status, YARA/APK readiness, hash-provider configuration booleans, and URL source status. |
| `POST` | `/api/register` | Start registration using JSON `username`, `email`, and `password`; stores only a pending password hash and OTP hash until verification. Usernames are 3–32 characters, start with a letter, allow letters/numbers/underscore, and are unique case-insensitively. |
| `POST` | `/api/auth/register` | Registration-start alias. |
| `POST` | `/api/register/resend` | Resend a pending registration code using JSON `email`; replaces the prior code. |
| `POST` | `/api/auth/register/resend` | Registration resend alias. |
| `POST` | `/api/register/verify` | Verify JSON `email` and 6-digit `otp`, create the account, and sign in. |
| `POST` | `/api/auth/register/verify` | Registration verification alias. |
| `POST` | `/api/login` | Sign in with JSON `identifier` (username or email) and `password`; legacy `email` is still accepted. |
| `POST` | `/api/auth/login` | Login alias. |
| `POST` | `/api/logout` | Clear the session. |
| `POST` | `/api/auth/logout` | Logout alias. |
| `GET` | `/api/me` | Return the signed-in user, or `user: null` for a guest. |
| `POST` | `/api/forgot-password` | Start password reset only for an email already registered with NexGuard. Unknown addresses return `404 EMAIL_NOT_REGISTERED` and no OTP is generated, saved, or sent. Registered addresses receive a 6-digit SHA-256-hashed OTP. |
| `POST` | `/api/verify-reset-code` | Verify a 6-digit password reset code. |
| `POST` | `/api/reset-password` | Update password with verified OTP and clear active session. |
| `POST` | `/api/account/delete/request` | Send a 6-digit, 10-minute deletion OTP to the signed-in account email. |
| `POST` | `/api/account/delete/confirm` | Verify the deletion OTP, remove the account and account-linked data transactionally, and clear the session. |
| `POST` | `/api/support` | Validate and store a support message; optional `scan_id` must belong to the signed-in user. Email copy includes verified scan ID/type/verdict/risk and response reports `email_delivery`. |
| `POST` | `/api/complaints` | Store a user-reviewed cyber-incident report (rejects pasted OTPs/PINs/passwords/card numbers) and return a one-time private tracking code plus an editable factual draft. |
| `POST` | `/api/complaints/status` | Return status and the report draft when given the reference and private tracking code. |
| `DELETE` | `/api/complaints/status` | Permanently delete a complaint when given its matching reference and private tracking code. |
| `GET` | `/api/admin/complaints` | Staff queue (audit-logged); requires `X-Admin-Token` and `NEXGUARD_ADMIN_TOKEN`. |
| `PATCH` | `/api/admin/complaints/<reference>` | Update complaint status with optional user-visible note (audit-logged); requires the staff token. |
| `GET` | `/api/admin/support` | Staff support-messages queue (audit-logged); requires the staff token. |
| `POST` | `/api/scan/file` | Scan multipart file field `file`. |
| `POST` | `/api/scan/apk` | Scan multipart `.apk` file field `file`. |
| `POST` | `/api/scan/url` | Check JSON `url`; NexGuard never visits the URL. |
| `POST` | `/api/scan/qr` | Submit decoded QR `content` as JSON (the frontend decodes images in the browser and never uploads the image); if it is a URL, run the URL detection pipeline without visiting it. Hosted mode rejects multipart QR images. Local legacy clients may send multipart `file` up to the independent 15 MiB local limit. Signed-in history records QR scans as `QR`; saved QR metadata omits the decoded payload. |
| `POST` | `/api/feedback` | Store user feedback (`category`, optional `scan_id`, `target_type`, `comment`) separately from scan verdicts. |
| `GET` | `/api/feedback/summary` | Return aggregate feedback counts and percentages by category only; individual notes and scan metadata are never included. |

Feedback notes are rejected when they appear to contain OTPs, passwords, PINs, CVVs, or card details. They are removed after `NEXGUARD_FEEDBACK_RETENTION_DAYS` (default 90; clamped to 1–365 days). Set `NEXGUARD_DISABLE_COMPLAINTS_STORAGE=1` or `NEXGUARD_PERSISTENCE_MODE=none` to disable feedback storage and summaries.
| `GET` | `/api/scans?limit=100` | List only the signed-in user’s scans; guests get an empty list. |
| `DELETE` | `/api/scans` | Delete only the signed-in user’s saved scans; guests are asked to log in. |
| `GET` | `/api/scans/<scan_id>` | Fetch a scan only if it belongs to the signed-in user. |

## Security and retention behavior

- Passwords are stored as Werkzeug hashes. Login failures use the same “Wrong email/username or password” message for either unknown identifier or wrong password. Existing users receive a deterministic unique username during the database migration; they can continue signing in with their email or use that username.
- Session cookies are HttpOnly and SameSite=Lax, expire after seven days, and use Secure when the request is HTTPS or `SESSION_COOKIE_SECURE=true` is configured.
- Guests can scan, but cannot view saved history. Member scan history is private to its owner.
- Scan records older than 90 days are deleted once at server startup.
- Rate limits are stored in SQLite (`rate_limits` table) so counters persist across server restarts in single-host deployments: 30 scan requests per IP per minute, 5 auth/OTP requests per IP per minute, 3 registration/deletion code sends per email per 10 minutes, 5 OTP checks per email per 10 minutes, 10 complaint submissions/status checks per IP per minute, 8 tracking lookups per complaint reference per 10 minutes, and 60 staff route checks per IP per minute. Blocked attempts count; multi-region serverless deployments would require an external KV/database store.
- Only one file/APK scan runs at a time. Local file/APK uploads default to a conservative 50 MiB (hard configurable ceiling 100 MiB via `NEXGUARD_MAX_UPLOAD_MB`). The frontend decodes QR images in the browser with an 8 MB limit and submits only decoded text; it never uploads the image. A 15 MiB multipart QR route remains for local legacy clients and is rejected in hosted mode. File/APK uploads are checked for actual saved size, given random temporary filenames, never executed, and deleted after scanning (including error paths). Raising limits toward the 100 MiB ceiling depends on host memory, disk, and scan-time performance. Uploaded content is not stored in SQLite.
- Bounded archive inspection checks ZIP/TAR/GZ/APK/OOXML headers in memory without extracting contents to disk. If encrypted entries, traversal paths, or configured depth/entry/ratio/size/time limits are hit (`archive_inspection`), deep YARA/APK scans are skipped (`not_run`) when limits are exceeded.
- Office macro inspection checks OOXML (`xlsm`/`docm`/`pptm`) for `vbaProject.bin` via Python's `zipfile` and uses optional `oletools>=0.60.2` (BSD license, static `VBA_Parser`, never executing macros) for macro keywords and legacy `.doc`/`.xls`/`.ppt`/`.rtf` files. If `oletools` is absent or fails, `office_macro` reports `unavailable` or `failed` rather than clean.
- APK analysis extracts manifest metadata, signing-certificate SHA-256, `min_sdk`/`target_sdk`, `android:debuggable`, and exported components statically via Androguard; these are structural signals, not proof of maliciousness or publisher authenticity.
- Complaint submissions accept text only; do not attach files or include passwords, PINs, OTPs, or full payment-card details. They are retained for up to 90 days; cleanup runs at startup and before complaint creation/status checks. The tracking code is returned once; NexGuard stores only its SHA-256 hash. Anyone with both the reference and tracking code can view that complaint, so keep them private.
- Complaint drafts contain user-provided claims and are not verified by NexGuard. The user must review and submit them through the linked official portal. NexGuard never collects government OTPs or submits the report.
- Registration challenges older than one day and expired/used account-deletion challenges are pruned at startup. Consumed or failed registration/deletion challenges have their OTP and password hashes cleared.
- All SQL uses `?` placeholders. Internal exceptions are logged by the server; clients receive generic error messages without stack traces or local paths.
- On Windows, restrict local file ACLs on `Backend/nexguard.db` and `Backend/.env` so other local users cannot read stored history, complaints, or secrets (`icacls "nexguard.db" /inheritance:r /grant:r "${env:USERNAME}:(F)" "BUILTIN\Administrators:(F)" "NT AUTHORITY\SYSTEM:(F)"` and the same for `.env`).

## URL feeds and optional reputation lookups

Run `feeds/update_feeds.py` before the first URL scan and again when you want fresh data. It downloads OpenPhish and Phishing.Database feeds and, when `ABUSECH_AUTH_KEY` is configured, up to 1,000 recent URLhaus entries through its documented API. URLhaus requires a free abuse.ch Auth-Key for community API access; without one, that source is skipped. The updater bounds response sizes, keeps only HTTP/HTTPS entries, deduplicates them, and atomically replaces the blocklist only if at least one source succeeds. Local feeds are checked without sending the submitted URL to feed providers. NexGuard scans do not upload the submitted URL unless the user separately opts into an external reputation provider.

- Scan statuses: `threat_detected` (known-malware hash or threat-feed match), `warnings_found` (local structural/YARA/APK warnings), `no_detection` (at least one relevant check completed without a threat match; includes `partial_result: true` when other checks did not run; never means safe), `inconclusive` (no relevant detection check completed; preserves heuristic `risk_level` if URL heuristics fired and is never cached as clean), `scan_error`, and `qr_non_url`.
- Optional external lookups (Google Safe Browsing, PhishTank, and RDAP domain registration age) are disabled unless the user checks the consent box on the URL or QR scanner. If enabled, the submitted URL (or registrable domain for RDAP) is sent to each applicable provider. Do not enable this for links that may contain private access tokens or account details unless the user has removed them.
- Optional file/APK hash reputation checks are off by default. With explicit opt-in, NexGuard sends only the SHA-256 fingerprint to CIRCL hashlookup and, if `MALWAREBAZAAR_AUTH_KEY` is configured, MalwareBazaar. File bytes are never sent to these providers. A hash can still identify a known file. CIRCL reports catalog context and is not a malware verdict; MalwareBazaar is a community malware-sample database, not a complete antivirus engine. MalwareBazaar community API is fair-use and may require a paid commercial subscription for business/for-profit use. See [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) and [MalwareBazaar API](https://bazaar.abuse.ch/api/) terms before enabling for a public service.
- NexGuard does not currently upload files to YARAify or MetaDefender. Those providers require sending file contents for full file scanning; they stay out of this privacy-first integration until a separate upload-consent flow and provider terms/retention review are completed.

For Google Safe Browsing, create a Google Cloud project, enable the API, and set `GSB_API_KEY`. Google documents Safe Browsing API use as non-commercial only; commercial services should use the appropriate commercial product. For PhishTank, create a free account, register the app, and set `PHISHTANK_API_KEY`. Its documented API uses POST requests and applies rate limits; verified valid matches are reported. Example:

```powershell
$env:GSB_API_KEY = "your_key"
$env:PHISHTANK_API_KEY = "your_key"
.\start_nexguard.bat
```

Without provider keys, URL checks use the local blocklist and URL-shape heuristics only. External checks show “Not run” when consent is off (whether configured or not), “Unavailable” when consent is on but a required provider is not configured, and separate completed, threat-match, cached, timeout, and failure/rate-limit states. The result distinguishes providers that actually ran from cached RDAP data (which does not trigger a request for the current scan). Provider requests have short timeouts and response bodies are capped at 1 MiB. The health endpoint reports which sources are configured and the local blocklist age. Review [PhishTank API details](https://phishtank.net/api_info.php), [PhishTank terms](https://phishtank.net/terms.php), and [Google Safe Browsing usage restrictions](https://developers.google.com/safebrowsing/v4/usage-limits) before enabling providers.

## What NexGuard cannot detect

- Brand-new scams that are not in a configured threat list.
- Risks visible only inside a website, such as payment fraud or illegal goods.
- Content-based threats inside pages or downloads that URL checks do not inspect.

Links are never visited. URL detection is based on threat lists, optional Google Safe Browsing, and shape heuristics. When no configured reputation check can provide an answer, NexGuard reports “Could not confirm” instead of guessing.

## Vercel deployment boundary

See [../DEPLOYMENT.md](../DEPLOYMENT.md) for the full sourced evaluation (accessed 2026-12-16) and platform limits.

In short, the current Flask app is a local, stateful prototype—not a serverless Vercel Function deployment. It writes SQLite data to disk (`nexguard.db`), relies on host YARA and a local URL blocklist, and uses a conservative local file/APK upload limit (`NEXGUARD_MAX_UPLOAD_MB`, `50` MiB default, `100` MiB hard configurable ceiling). Vercel deployments must keep binary uploads disabled unless a separate scanning backend is configured. Do not repurpose platform request limits as malware-scan upload limits.

The current Vercel configuration routes the Flask app through `api/index.py` and copies the static frontend to `public/`; it is no longer a static-only deployment configuration. Hosted binary uploads are disabled because there is no consented hosted file scanner integrated yet. Stateful hosted APIs return `503 PERSISTENCE_UNAVAILABLE` until a durable PostgreSQL `DATABASE_URL` is configured. Gmail SMTP is local-only; use a configured Brevo or Resend API for hosted email. See [../docs/VERCEL_DEPLOYMENT.md](../docs/VERCEL_DEPLOYMENT.md) for the verified current state and deployment blockers. No live Vercel deployment has been verified.

## Complaint API

`POST /api/complaints` accepts JSON fields `category`, `suspect_identifier`, `description`, and `consent: true`, with optional `incident_date`, `loss_amount`, `evidence_notes`, `contact_email`, and an owned saved `scan_id`. A successful response includes `complaint.reference`, a one-time `tracking_token`, status, editable plain-text `draft`, and `email_delivery` (`sent` or `failed`). Save the reference and token; NexGuard cannot recover the token later. After saving, a plain-text incident copy is sent to `SMTP_NOTIFY_TO`; it contains the reference and submitted incident fields, never the tracking token/hash.

`POST /api/support` accepts `name`, `email`, `topic`, and `message`, with optional blank honeypot field `website` and optional saved `scan_id`. The selected scan must belong to the signed-in session; the server reads its facts from SQLite and saves them with the message. The response includes `attached_scan` and `email_delivery`. Guest users may send support without attaching a saved scan. The support form does not accept evidence uploads.

Registration requests require `username`, `email`, and `password`, and return `409` if the email or username is already in use. The account is created only after `/api/register/verify` accepts its emailed code. Password-reset requests explicitly return `404 EMAIL_NOT_REGISTERED` for addresses without a NexGuard account; no reset challenge is created and no email is sent. Password reset, registration, and account deletion OTPs are six digits, stored as SHA-256 hashes, expire after 10 minutes, and are rate limited. If SMTP is missing, OTP endpoints return an explicit configuration error; only the existing loopback-only password-reset dev path can return a code in JSON, and only for an existing account.

Account deletion requires a signed-in session and a fresh code sent to the email on that account. Deletion removes saved scans, account-linked feedback, account-linked complaints and timeline events, reset/registration challenges, and the user in one SQLite transaction. Anonymous complaints (`user_id IS NULL`) remain. Flask sessions are signed client-side cookies rather than rows in a sessions table; deleted user records cause old cookies to be cleared on their next request.

## Local email and workflow check

1. Copy `Backend/.env.example` to `Backend/.env`; configure `SMTP_USER=nexguardworkspace@gmail.com`, `SMTP_APP` with the Google App Password, and optionally `SMTP_NOTIFY_TO`.
2. Start the backend using `start_nexguard.bat` and open <http://127.0.0.1:8000/api/health>. Confirm `mail.configured` is `true` (only a masked sender is shown).
3. In the UI at <http://127.0.0.1:8000>, register with an email you control. Confirm the code arrives, then verify it. Try login before verification in a fresh test email; it must fail.
4. Sign in and request account deletion. Confirm the email code, then verify the user and linked rows are gone and the old password cannot log in.
5. Submit a test support request and complaint. Confirm each is stored in the staff list and a copy arrives at `SMTP_NOTIFY_TO`. The complaint email must not contain its one-time tracking code.
6. Stop the server after testing and remove test records if the local DB will be reused.

To check status, send `POST /api/complaints/status` with JSON `{ "reference": "NGC-…", "tracking_token": "…" }`. Staff can list/update cases through the routes above; keep the admin token server-side and rotate it if exposed. Current statuses are `received`, `under_review`, `needs_information`, `draft_prepared`, and `closed`.

## Self-tests

From the `Backend` folder, run:

```powershell
.\venv\Scripts\python.exe test_backend.py
.\venv\Scripts\python.exe test_improvements.py
.\venv\Scripts\python.exe -m unittest test_feeds
.\venv\Scripts\python.exe test_url_matrix.py
```

`test_backend.py` finishes with `ALL GOOD`, `test_improvements.py` exits with `OK`, and the offline URL matrix writes `../docs/URL_SCANNER_AUDIT.md`. The URLhaus updater unit tests mock responses and never contact URLhaus.
