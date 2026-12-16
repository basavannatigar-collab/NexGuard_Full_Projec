# NexGuard

NexGuard is a Flask and SQLite security-analysis prototype. It accepts files, APKs, URLs, QR images, and text-only cyber-incident complaint drafts, reports per-engine coverage and evidence, and never opens, installs, or visits submitted items.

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

On first launch, the batch file creates the Python 3.12 virtual environment and installs the requirements. It starts ClamAV when installed and opens `http://127.0.0.1:8000/`. Keep the server window open while using NexGuard. Run `stop_nexguard.bat` to stop it.

Use the backend-served `http://127.0.0.1:8000/` page for same-origin access. If you serve `Frontend/index.html` from another local origin, set `ALLOWED_ORIGIN` to that exact origin before starting the backend and use `?api=http://127.0.0.1:8000` if needed. Cross-origin access is disabled by default.

The feed updater prints an OK or FAIL line for each feed. It replaces the current blocklist only if at least one feed succeeds. The server reloads the blocklist after its file changes and warns at startup if it is missing or over seven days old. If the update fails, an existing blocklist is preserved.

## Environment variables

Set variables in PowerShell before starting the server. For example:

```powershell
$env:SECRET_KEY = "replace-with-a-long-random-secret"
.\start_nexguard.bat
```

`SECRET_KEY` has a random development fallback; set a stable random value for deployment so sessions survive restarts. `SESSION_COOKIE_SECURE=true` enables the Secure cookie flag for HTTPS deployments; leave it unset for local HTTP. `DEBUG=1` uses Flask’s development server instead of Waitress. `HOST` defaults to `127.0.0.1`.

Other optional settings:

| Variable | Purpose / default |
|---|---|
| `GSB_API_KEY` | Enables Google Safe Browsing lookups; unset by default. |
| `PHISHTANK_API_KEY`, `PHISHTANK_USER_AGENT` | Enables PhishTank URL lookups; unset by default. User opt-in is required before NexGuard sends a URL to external providers. |
| `ABUSECH_AUTH_KEY` | Optional Auth-Key header passed to abuse.ch feeds in `feeds/update_feeds.py`. |
| `NEXGUARD_DB` | SQLite file path; defaults to `Backend/nexguard.db`. |
| `NEXGUARD_BLOCKLIST` | URL blocklist path; defaults to `Backend/feeds/blocklist.txt`. |
| `ALLOWED_ORIGIN` | Optional exact origin for a separately hosted frontend (for example `http://127.0.0.1:5500`). Cross-origin access is disabled unless explicitly configured. |
| `NEXGUARD_ADMIN_TOKEN` | Long random secret required by the staff complaint-list and status-update API. Never expose it to the browser. |
| `CLAMD_HOST`, `CLAMD_PORT` | ClamAV daemon address; default `127.0.0.1:3310`. |
| `CLAMD_SOCKET` | Optional ClamAV Unix socket path. |
| `CLAM_TIMEOUT` | ClamAV scan timeout in seconds; default `300`. |
| `CLAMSCAN_PATH` | Optional path to the `clamscan` fallback executable. |
| `FILE_CACHE_HOURS` | File-result cache duration; default `168` hours. |
| `URL_CACHE_HOURS` | URL-result cache duration; default `24` hours. |
| `ARCHIVE_MAX_ENTRIES`, `ARCHIVE_MAX_UNCOMPRESSED_MB`, `ARCHIVE_MAX_RATIO`, `ARCHIVE_MAX_DEPTH`, `ARCHIVE_SCAN_SECONDS`, `ARCHIVE_NESTED_MAX_MB` | Bounded archive inspection caps (`2000` entries, `2048` MB uncompressed, `100` ratio, depth `2`, `5.0`s budget, `16` MB nested buffer). Archives exceeding limits stop deep ClamAV/YARA/APK scans. |
| `SMTP_USER`, `SMTP_APP` | Optional Gmail sender and app password for password-reset email. These are not needed for complaint status tracking; no complaint email is sent. |
| `SMTP_PORT`, `MAIL_FROM_NAME`, `MAIL_DEV_OTP` | Optional mail settings; defaults are `587`, `NexGuard`, and disabled. |

Support messages are stored in SQLite; the app does not send support or complaint emails.

## API routes

All errors use JSON shaped like `{"error": "friendly message", "error_code": "MACHINE_CODE", "diagnostics_id": "NGD-..."}` (with optional `next_action` / `next_actions`). The health response reports engine readiness and URL blocklist count and age; it does not include local filesystem paths.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/` | Serve the frontend. |
| `GET` | `/config.js` | Configure the frontend to use the current origin. |
| `GET` | `/<path:filename>` | Serve frontend static assets such as CSS, JavaScript, and images. |
| `GET` | `/api/health` | Server status, ClamAV/YARA/APK readiness, and URL source status. |
| `POST` | `/api/register` | Create an account from JSON `email` and `password`. |
| `POST` | `/api/auth/register` | Registration alias. |
| `POST` | `/api/login` | Sign in with JSON `email` and `password`. |
| `POST` | `/api/auth/login` | Login alias. |
| `POST` | `/api/logout` | Clear the session. |
| `POST` | `/api/auth/logout` | Logout alias. |
| `GET` | `/api/me` | Return the signed-in user, or `user: null` for a guest. |
| `POST` | `/api/forgot-password` | Start 3-step password reset with a 6-digit SHA-256 hashed OTP. |
| `POST` | `/api/verify-reset-code` | Verify a 6-digit password reset code. |
| `POST` | `/api/reset-password` | Update password with verified OTP and clear active session. |
| `POST` | `/api/support` | Validate and store a support message; no email is sent. |
| `POST` | `/api/complaints` | Store a user-reviewed cyber-incident report (rejects pasted OTPs/PINs/passwords/card numbers) and return a one-time private tracking code plus an editable factual draft. |
| `POST` | `/api/complaints/status` | Return status and the report draft when given the reference and private tracking code. |
| `DELETE` | `/api/complaints/status` | Permanently delete a complaint when given its matching reference and private tracking code. |
| `GET` | `/api/admin/complaints` | Staff queue (audit-logged); requires `X-Admin-Token` and `NEXGUARD_ADMIN_TOKEN`. |
| `PATCH` | `/api/admin/complaints/<reference>` | Update complaint status with optional user-visible note (audit-logged); requires the staff token. |
| `GET` | `/api/admin/support` | Staff support-messages queue (audit-logged); requires the staff token. |
| `POST` | `/api/scan/file` | Scan multipart file field `file`. |
| `POST` | `/api/scan/apk` | Scan multipart `.apk` file field `file`. |
| `POST` | `/api/scan/url` | Check JSON `url`; NexGuard never visits the URL. |
| `POST` | `/api/scan/qr` | Decode an uploaded QR image (`file`) or camera-decoded `content`; if it is a URL, run it through the URL detection pipeline without visiting it. |
| `POST` | `/api/feedback` | Store user feedback (`category`, optional `scan_id`, `target_type`, `comment`) separately from scan verdicts. |
| `GET` | `/api/feedback/summary` | Return aggregate feedback counts and percentages by category plus recent anonymized entries. |
| `GET` | `/api/scans?limit=100` | List only the signed-in user’s scans; guests get an empty list. |
| `DELETE` | `/api/scans` | Delete only the signed-in user’s saved scans; guests are asked to log in. |
| `GET` | `/api/scans/<scan_id>` | Fetch a scan only if it belongs to the signed-in user. |

## Security and retention behavior

- Passwords are stored as Werkzeug hashes. Login failures use the same “Wrong email or password” message for either unknown email or wrong password.
- Session cookies are HttpOnly and SameSite=Lax, expire after seven days, and use Secure when the request is HTTPS or `SESSION_COOKIE_SECURE=true` is configured.
- Guests can scan, but cannot view saved history. Member scan history is private to its owner.
- Scan records older than 90 days are deleted once at server startup.
- Rate limits are stored in SQLite (`rate_limits` table) so counters persist across server restarts in single-host deployments: 30 scan requests per IP per minute, 5 register/login attempts per IP per minute, 10 complaint submissions/status checks per IP per minute, 8 tracking lookups per complaint reference per 10 minutes, and 60 staff route checks per IP per minute. Blocked attempts count; multi-region serverless deployments would require an external KV/database store.
- Only one file/APK scan runs at a time. Uploads are capped at 700 MB, checked for actual saved size, given random temporary filenames, and deleted after scanning. Uploaded content is not stored in SQLite.
- Bounded archive inspection checks ZIP/TAR/GZ/APK/OOXML headers in memory without extracting contents to disk. If encrypted entries, traversal paths, or configured depth/entry/ratio/size/time limits are hit (`archive_inspection`), deep ClamAV/YARA/APK scans are skipped (`not_run`) when limits are exceeded.
- Office macro inspection checks OOXML (`xlsm`/`docm`/`pptm`) for `vbaProject.bin` via Python's `zipfile` and uses optional `oletools>=0.60.2` (BSD license, static `VBA_Parser`, never executing macros) for macro keywords and legacy `.doc`/`.xls`/`.ppt`/`.rtf` files. If `oletools` is absent or fails, `office_macro` reports `unavailable` or `failed` rather than clean.
- APK analysis extracts manifest metadata, signing-certificate SHA-256, `min_sdk`/`target_sdk`, `android:debuggable`, and exported components statically via Androguard; these are structural signals, not proof of maliciousness or publisher authenticity.
- Complaint submissions accept text only; do not attach files or include passwords, PINs, OTPs, or full payment-card details. They are retained for up to 90 days; cleanup runs at startup and before complaint creation/status checks. The tracking code is returned once; NexGuard stores only its SHA-256 hash. Anyone with both the reference and tracking code can view that complaint, so keep them private.
- Complaint drafts contain user-provided claims and are not verified by NexGuard. The user must review and submit them through the linked official portal. NexGuard never collects government OTPs or submits the report.
- All SQL uses `?` placeholders. Internal exceptions are logged by the server; clients receive generic error messages without stack traces or local paths.

## URL feeds and optional reputation lookups

Run `feeds/update_feeds.py` before the first URL scan and again when you want fresh data. It downloads OpenPhish, Phishing.Database, and URLhaus feeds, keeps only HTTP/HTTPS entries, deduplicates them, and writes the new blocklist atomically. Local feeds are checked without sending the submitted URL to the feed provider.

- Scan statuses: `threat_detected` (known ClamAV/feed match), `warnings_found` (local structural/YARA/APK warnings found while ClamAV was unavailable or failed), `no_detection` (completed configured checks found no match; includes `partial_result: true` if optional checks did not run), `inconclusive` (required engine/feed did not run; preserves heuristic `risk_level` if URL heuristics fired and is never cached as clean), `scan_error`, and `qr_non_url`.
- Optional external lookups (Google Safe Browsing, PhishTank, and RDAP domain registration age) are disabled unless the user checks the consent box on the URL or QR scanner. If enabled, the submitted URL (or registrable domain for RDAP) is sent to each applicable provider. Do not enable this for links that may contain private access tokens or account details unless the user has removed them.

For Google Safe Browsing, create a Google Cloud project, enable the API, and set `GSB_API_KEY`. Google documents Safe Browsing API use as non-commercial only; commercial services should use the appropriate commercial product. For PhishTank, create a free account, register the app, and set `PHISHTANK_API_KEY`. Its documented API uses POST requests and applies rate limits; verified valid matches are reported. Example:

```powershell
$env:GSB_API_KEY = "your_key"
$env:PHISHTANK_API_KEY = "your_key"
.\start_nexguard.bat
```

Without provider keys, URL checks use the local blocklist and URL-shape heuristics only. A provider that is configured but not consented to is shown as “Not run.” The health endpoint reports which sources are configured and the local blocklist age. Review [PhishTank API details](https://phishtank.net/api_info.php), [PhishTank terms](https://phishtank.net/terms.php), and [Google Safe Browsing usage restrictions](https://developers.google.com/safe-browsing/v4/usage-limits) before enabling providers.

## What NexGuard cannot detect

- Brand-new scams that are not in a configured threat list.
- Risks visible only inside a website, such as payment fraud or illegal goods.
- Content-based threats inside pages or downloads that URL checks do not inspect.

Links are never visited. URL detection is based on threat lists, optional Google Safe Browsing, and shape heuristics. When no configured reputation check can provide an answer, NexGuard reports “Could not confirm” instead of guessing.

## Vercel deployment boundary

See [../DEPLOYMENT.md](../DEPLOYMENT.md) for the full sourced evaluation (accessed 2026-12-16) and platform limits.

In short, the current Flask app is a local, stateful prototype—not a serverless Vercel Function deployment. It writes SQLite data to disk (`nexguard.db`), relies on host ClamAV/YARA and a ~63.5 MB local URL blocklist, and accepts local uploads up to 700 MB. Vercel Functions cap request/response bodies at 4.5 MB, have a read-only filesystem outside ephemeral `/tmp` (500 MB per instance), do not include ClamAV, and Hobby is restricted to personal/non-commercial use.

`NexGuard/vercel.json` deploys **only `Frontend/` as a static site** (`static_demo` mode via `NEXGUARD_CAPABILITIES` in `Frontend/config.js`), disabling binary file/APK uploads, live URL/QR scans, accounts, and server-side complaint persistence while preserving local browser draft preparation and `?preview` layouts. Do not host SQLite as a local serverless function file or enable hosted complaint submission without a durable cloud database (such as Neon Postgres) and server-side secrets (`SECRET_KEY`, `SESSION_COOKIE_SECURE=true`, exact `ALLOWED_ORIGIN`, `NEXGUARD_ADMIN_TOKEN`).

## Complaint API

`POST /api/complaints` accepts JSON fields `category`, `suspect_identifier`, `description`, and `consent: true`, with optional `incident_date`, `loss_amount`, `evidence_notes`, and `contact_email`. A successful response includes `complaint.reference`, a one-time `tracking_token`, status, and an editable plain-text `draft`. Save the reference and token; NexGuard cannot recover the token later.

To check status, send `POST /api/complaints/status` with JSON `{ "reference": "NGC-…", "tracking_token": "…" }`. Staff can list/update cases through the routes above; keep the admin token server-side and rotate it if exposed. Current statuses are `received`, `under_review`, `needs_information`, `draft_prepared`, and `closed`.

## Self-tests

From the `Backend` folder, run:

```powershell
.\venv\Scripts\python.exe test_backend.py
.\venv\Scripts\python.exe test_extra.py
.\venv\Scripts\python.exe test_improvements.py
```

`test_backend.py` and `test_extra.py` finish with `ALL GOOD`, and `test_improvements.py` exits with `OK`.
