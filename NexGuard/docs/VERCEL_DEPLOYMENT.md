# NexGuard Vercel Deployment

**Reviewed:** 2026-12-18  
**Status:** Vercel configuration and local function code exist, but no production deployment or hosted service credentials have been verified. Do not treat this document as proof of a live deployment.

## Current configuration in this checkout

The repository now defines a Vercel Python Function at `api/index.py`, which imports the existing Flask app from `Backend.main`. The project-root `scripts/build_vercel.py` copies `Frontend/` into Vercel's static `public/` directory. `vercel.json` sets a 60-second function duration and response security headers.

This is a transitional configuration. Hosted binary upload is **disabled by default** because no hosted file-scanning provider is wired to the scan flow with a distinct consent prompt. The Vercel request-body allowance is not evidence that a file was scanned. File and APK analysis remain local-backend features. The hosted function also cannot provide persistent accounts, support, feedback, complaint submissions, or history until `DATABASE_URL` points to a configured PostgreSQL database.

Without `DATABASE_URL`, `/api/health` can report that persistent API capabilities are unavailable; stateful API requests return a structured `503 PERSISTENCE_UNAVAILABLE`. A missing optional threat/email provider key should show an unavailable or not-configured state, not a clean scan. Hosted Gmail SMTP is rejected; hosted email must use Brevo or Resend.

## Vercel project setup

The Git repository contains the app in `NexGuard/`. In Vercel, set the project Root Directory to `NexGuard`, install dependencies from its root `requirements.txt`, and use the checked-in `vercel.json`. The function entry is `api/index.py`; do not set the project to a static-only output directory. No catch-all rewrite should send the SPA's hash routes to the Python function: hash fragments stay in the browser, and `/api/*` routes are handled by Flask.

Local checks from the `NexGuard/` directory:

```powershell
python scripts/build_vercel.py
node --check Frontend/app.js
python -m py_compile api/index.py Backend/main.py Backend/db.py
```

The static build copies frontend assets only; it does not verify Vercel's remote build packaging or a live deployment. Keep `Backend/.env`, local databases, local feeds, uploaded files, test fixtures, and local virtual environments out of the function bundle.

## Platform constraints and safe product limits

Vercel's current documentation says function request and response bodies are limited to 4.5 MB; its 20 MiB request-body beta is restricted to Pro/Enterprise configurations and does not increase a Hobby project's safe malware-analysis capacity. Standard Python function bundles are limited to 500 MB uncompressed. Function duration depends on Fluid Compute and plan; this project intentionally sets `maxDuration` to 60 seconds. Review current [Vercel function limits](https://vercel.com/docs/functions/limitations), [Python runtime and bundle guidance](https://vercel.com/docs/functions/runtimes/python), and [duration settings](https://vercel.com/docs/functions/configuring-functions/duration) before deployment.

The current hosted upload state is **0 MB / disabled**. Do not change it to 4 MB until all of the following are implemented and tested: a clearly separate file-sharing consent, a server-side provider adapter, provider timeout/size limits, safe polling and status mapping, and an accurate notice about the provider's data handling. MetaDefender Cloud's public API notice says submitting a file grants permission to share the submission results with its cybersecurity community; that requires clear user notice and affirmative consent. See [MetaDefender Cloud public API](https://metadefender.com/public-api) and [licensing](https://metadefender.com/licensing). A free account/API key is not a promise of private processing or unlimited use; confirm the current account limits and terms in the provider console. NexGuard does not currently integrate MetaDefender.

The existing hosted body parser is capped below Vercel's 4.5 MB edge limit, but binary scans are blocked before accepting file bytes. Local development keeps independent file/APK, QR, and archive limits. Never describe the Vercel platform's `/tmp` or deployment bundle allowance as user upload capacity.

## Database and persistence

The application selects PostgreSQL when `DATABASE_URL` is present and SQLite for local development. The Postgres adapter uses a small `psycopg_pool` pool (default maximum four connections, configurable up to eight) and releases connections after each operation. Configure a pooled Neon connection URL as `DATABASE_URL` in Vercel's server-side environment settings. Never put it in `Frontend/`, `/config.js`, a commit, or build output.

Before moving local records:

1. Back up the SQLite database using a method that preserves the source file.
2. Run a read-only preview from `Backend/`:

   ```powershell
   .\venv\Scripts\python.exe .\scripts\migrate_sqlite_to_postgres.py .\nexguard.db
   ```

3. Review the row counts and destination project. Set `DATABASE_URL` only in a protected shell/session or deployment environment.
4. Apply explicitly with `--apply`; the script opens SQLite read-only, copies rows in one PostgreSQL transaction, and does not delete or modify the source database.
5. Verify auth/OTP, account deletion, scan history, support, complaint tracking, feedback, provider cache, and rate limits against the destination before enabling public forms.

Local unit tests of SQL translation and SQLite cache behavior do not prove Neon connectivity, transaction behavior on Neon, or persistence across Vercel instances. Those require a configured test database and a deployment smoke test.

## Email configuration

Hosted email uses one of these API providers:

| Setting | Required values | Notes |
| --- | --- | --- |
| Brevo | `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY`, `EMAIL_FROM_ADDRESS` | Verify the sender in Brevo before sending. |
| Resend | `EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, `EMAIL_FROM_ADDRESS` | Verify the sending domain/address as required by Resend. |

`SMTP_USER` / `SMTP_APP` and Gmail STARTTLS are for local development only. The hosted code refuses Gmail SMTP even if those variables are present. Provider keys stay in Vercel's encrypted server environment; logs record failure type/status only. If no hosted email provider is configured, OTP actions must report email as unavailable and must not create a usable code or claim delivery. Support/complaint storage remains successful if a notification email fails, with accurate delivery status.

Free quotas and sender verification rules change; check each provider's current account dashboard and terms before enabling a public deployment. A local mocked SMTP test is not proof of email delivery.

## Provider and scan status

- **File hash checks:** CIRCL hashlookup and configured MalwareBazaar are local analyzer integrations. They receive SHA-256 only after the existing explicit hash-reputation opt-in; file bytes are not sent. CIRCL is catalog context, not a malware verdict. VirusTotal is not currently integrated by this checkout.
- **URL checks:** existing local URL-shape heuristics, local feed, and optional Safe Browsing/PhishTank/RDAP checks are implemented in the local analyzer. External URL calls require the explicit URL consent boolean. This is not the planned hosted provider registry, daily-budget system, or complete result contract.
- **QR:** image decoding uses browser `BarcodeDetector` with bundled jsQR fallback. The frontend submits decoded text to the API; Vercel rejects QR-image multipart uploads.
- **APK:** bounded static parsing exists for the local backend. No hosted APK upload should be advertised while hosted binary uploads are disabled.
- **Unavailable providers:** no key, timeout, quota, or error is not a “safe” result. Do not advertise MetaDefender, VirusTotal, Hybrid Analysis, Cloudflare URL Scanner, Google Web Risk, OTX, or AbuseIPDB as active integrations unless their adapters are implemented, configured, and independently tested.

## Secrets and required environment

Configure only in Vercel server-side settings, and use separate values for Preview and Production:

- `DATABASE_URL`: pooled PostgreSQL URL.
- `SECRET_KEY`: at least 32 random characters, stable across instances.
- `NEXGUARD_ADMIN_TOKEN`: at least 32 random characters when staff/complaint administration is enabled.
- `SESSION_COOKIE_SECURE=true` for HTTPS deployments; Vercel runtime enforces secure session cookies.
- `NEXGUARD_DEPLOYMENT_MODE=production` (or Vercel's `VERCEL=1` runtime flag).
- `EMAIL_PROVIDER=brevo` with `BREVO_API_KEY`, or `EMAIL_PROVIDER=resend` with `RESEND_API_KEY`; configure `EMAIL_FROM_ADDRESS`.
- Optional analysis-provider keys only after terms, consent wording, logging, and test coverage are reviewed.

Do not set `EMAIL_PROVIDER=smtp` in Vercel. Never commit `.env`, API keys, database URLs, user OTPs, or staff tokens. Rotate any credential accidentally pasted into source control or chat.

## Do not deploy publicly until these blockers are cleared

1. Configure and test Neon persistence; confirm migrations and multi-instance behavior.
2. Configure one hosted email provider and verify registration, reset, deletion, and notification delivery in a controlled test account.
3. Implement the remaining provider registry/adapters, explicit consent, provider-specific limits and caching; currently only the legacy URL/hash integrations are present.
4. Keep hosted file/APK uploads disabled until the file scanning provider and file-sharing consent are in place. MetaDefender public API sharing terms require special care.
5. Run the full backend/frontend test suite, Vercel build, and a deployment smoke test on a non-sensitive test environment.
6. Review privacy/retention disclosures and staff access against the actual hosted database and provider settings.
7. Use a real domain and inspect HTTPS, security headers, error routes, and share metadata after deployment. No Vercel deployment has been verified by this repository-only review.

Vercel Hobby is documented for personal or non-commercial use only; check the current [Hobby plan](https://vercel.com/docs/plans/hobby) and [Vercel terms](https://vercel.com/legal/terms) before publishing. Confirm the relevant use is permitted. This project is not yet proven production-ready or fully secure.
