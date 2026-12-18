# NexGuard on Vercel

## Deployment

Set the Vercel project root to `NexGuard`. The Python entrypoint is `api/index.py`, which exports the Flask app. The build copies `Frontend/` to `public/`. Python dependencies are declared in `pyproject.toml` and `requirements.txt`. The function duration is set to 60 seconds.

Vercel documents a 4.5 MB request/response body limit and a 500 MB uncompressed Python function bundle limit. Memory and maximum duration depend on plan and compute configuration. NexGuard caps the entire hosted request at 4,000,000 bytes. The browser sends hosted files as raw bodies so multipart framing does not consume the file allowance. Temporary files use `/tmp` and are deleted after processing. The deployment bundle is not upload capacity. See [function limits](https://vercel.com/docs/functions/limitations), [Python runtime](https://vercel.com/docs/functions/runtimes/python), and [duration](https://vercel.com/docs/functions/configuring-functions/duration).

The [Hobby plan](https://vercel.com/docs/plans/hobby) is for personal, non-commercial use. Check the current plan terms before deploying for an organization.

## Server settings

Set these in Vercel server-side environment settings for the intended environment. Never commit credentials or expose them through frontend configuration.

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Neon pooled PostgreSQL connection string. Required for hosted persistent features. Without it, stateful routes return 503. |
| `SECRET_KEY` | Stable random secret of at least 32 characters for session cookies. |
| `NEXGUARD_ADMIN_TOKEN` | Separate random staff token of at least 32 characters. |
| `EMAIL_PROVIDER` | `brevo` or `resend` on Vercel. SMTP is local only. |
| `BREVO_API_KEY` / `RESEND_API_KEY` | Key for the selected provider. |
| `EMAIL_FROM_ADDRESS`, `MAIL_FROM_NAME` | Verified sender address and display name. |
| `SMTP_NOTIFY_TO` | Operator notification recipient, defaults to `nexguardworkspace@gmail.com`. |
| `NEXGUARD_MAX_UPLOAD_MB` | Hosted ceiling is 4 decimal MB, even if configured higher. |

Without `DATABASE_URL`, hosted URL and browser-decoded QR checks run locally on the server using structural heuristics only. Results are not saved and external lookups are disabled until durable storage is configured. Accounts, binary uploads, support and complaint storage remain disabled.

Create a [Neon Free](https://neon.com/pricing) project, copy its pooled connection string into `DATABASE_URL`, and redeploy. The free plan has compute, storage and transfer limits. For local SQLite migration, back up the source, run `Backend/scripts/migrate_sqlite_to_postgres.py` in preview mode first, then use `--apply` against the intended database. Verify row counts and account ownership before switching traffic.

For email, verify the sender in [Brevo](https://developers.brevo.com/docs) or verify a domain with [Resend](https://resend.com/docs/dashboard/domains/introduction). Configure the matching key and sender. Gmail SMTP credentials are never used on Vercel. OTP delivery and operator notifications require an actual delivery test. A saved support message can succeed even when its notification fails.

## Optional providers

All external lookups require user consent. Provider credentials are server-only. The budgets below are NexGuard's local caps, and provider quotas may be lower.

| Provider | Environment variable | Data and limitations |
| --- | --- | --- |
| [MetaDefender Cloud](https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4) | `METADEFENDER_API_KEY` | File upload up to 4 MB on hosted scans with separate file-sharing consent. Hash and URL lookups use separate lookup consent. Public submissions may share results with the cybersecurity community. Verify account quotas and [public API terms](https://metadefender.com/public-api). |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | None | SHA-256 catalog lookup. A record is context, not a malware verdict. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/) | `MALWAREBAZAAR_AUTH_KEY` | SHA-256 lookup. The abuse.ch key is required. |
| [VirusTotal](https://docs.virustotal.com/reference/file-info) | `VIRUSTOTAL_API_KEY` | Hash-only lookup. Public API is non-commercial and limited to 4/minute and 500/day. See [API terms](https://docs.virustotal.com/reference/public-vs-private-api). |
| [Google Safe Browsing v5](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search) | `GSB_API_KEY` | URL lookup for non-commercial use. |
| [Google Web Risk](https://cloud.google.com/web-risk/pricing) | `GOOGLE_WEB_RISK_API_KEY` | URL lookup. First 100,000 monthly lookup calls are free, then usage is billable. Configure billing safeguards. |
| [PhishTank](https://phishtank.org/api_info.php) | `PHISHTANK_API_KEY` | URL lookup, subject to service limits. |
| [OTX](https://otx.alienvault.com/) | `OTX_API_KEY` | Domain pulse context. A pulse alone is not proof of maliciousness. |
| [AbuseIPDB](https://docs.abuseipdb.com/) | `ABUSEIPDB_API_KEY` | IP-host URLs only. Free individual check quota is 1,000/day; NexGuard caps it at 900/day. |
| [urlscan.io](https://urlscan.io/docs/search/) | `URLSCAN_API_KEY` | Searches historical domain results only. No new public scans are submitted. Search results are context. |
| [Hybrid Analysis](https://www.hybrid-analysis.com/docs/api/v2) | `HYBRID_ANALYSIS_API_KEY` | Optional historical SHA-256 search after other hash checks. No file is submitted. Free sandbox submissions may be public; this integration does not submit files. |
| RDAP | None | Domain registration metadata when consented. Availability depends on the registry. |

Provider prices and quotas can change. Confirm eligibility in each dashboard. No Hybrid Analysis submissions or Cloudflare URL Scanner integration are currently implemented. Public sandbox submissions can expose sensitive material and require a separate consent design before enabling them.

NexGuard caches provider lookups in the database with consent-specific scope, applies local per-provider budgets and uses a short failure pause. Identical concurrent requests are suppressed. A timeout or unavailable provider cannot establish safety. Legacy CIRCL, MalwareBazaar, Safe Browsing, PhishTank and RDAP lookups use the same durable budget and cache mechanism with separate local limits. File hash consent is separate from MetaDefender file-sharing consent. Hosted binary scanning is enabled only when durable storage and the MetaDefender key are configured.

## Local feeds and scanning

Run `python Backend/feeds/update_feeds.py` locally to refresh Phishing.Database. Its [MIT license](https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE) is included in `Backend/feeds/PHISHING_DATABASE_LICENSE.txt`. URLhaus requires `ABUSECH_AUTH_KEY`; PhishTank bulk data requires `PHISHTANK_API_KEY`. [OpenPhish terms](https://www.openphish.com/terms.html) require prior written permission for organizational detection use and redistribution. The updater skips it unless `NEXGUARD_OPENPHISH_WRITTEN_PERMISSION=1` is set after obtaining the relevant permission. The generated blocklist is excluded from Vercel uploads. PhishTank is also an optional online lookup.

For a hosted snapshot, run `python Backend/feeds/build_hosted_snapshot.py --source phishing_database --acknowledge-source-terms` locally. Add `--source urlhaus`, `--source phishtank` or `--source openphish` only after reviewing the relevant terms and redistribution rights. OpenPhish also requires `NEXGUARD_OPENPHISH_WRITTEN_PERMISSION=1`. Configure the corresponding keys locally for sources that require them. The generated `Backend/feeds/hosted_snapshot.json` contains normalized URL SHA-256 fingerprints, source timestamps and truncation flags. It can be versioned with the project when redistribution is permitted and must be included in the Vercel deployment. Each source is capped at 12,000 fingerprints, so this is a partial snapshot. Snapshots older than seven days are ignored. Refresh and redeploy manually. No user URLs are sent by the snapshot builder. Do not publish a snapshot where the source terms prohibit redistribution.

Hosted functions do not run ClamAV, native YARA or OpenCV. APKs use bounded ZIP and manifest parsing; signature block presence does not verify publisher identity. PE and PDF checks inspect limited structure. Office ZIP checks are limited, and legacy Office macro analysis requires local dependencies. QR images decode in the browser using BarcodeDetector or jsQR. Only decoded content is sent to the backend. Hosted QR-image uploads are rejected.

For full antivirus scanning, large APKs or stronger isolation, use a separately managed worker behind the Vercel frontend. Evaluate hosting costs and isolation before sending user files to it.

## Verification and rotation

For a protected preview, run `python scripts/verify_vercel.py https://YOUR-DEPLOYMENT.vercel.app --check-size` from the project root with the authenticated Vercel CLI. The script uses synthetic input, requests no external reputation lookups, and optionally sends a 4,000,001-byte body to verify the 413 response. It exits nonzero when required capabilities are unconfigured. It checks reported consent states, not network traffic inside the deployed function. Real email delivery, live provider results and cross-instance persistence still require separate checks after configuration.

Hosted APK inspection reads bounded ZIP manifest data and, when present, fingerprints embedded v2/v3 signing certificate fields. It does not verify APK signatures or publisher identity. Legacy v1-only certificate fingerprints are unavailable in the hosted parser. The signing block format follows the [Android v2](https://source.android.com/docs/security/features/apksigning/v2) and [v3](https://source.android.com/docs/security/features/apksigning/v3) specifications.

From the project root, run `python Backend/scripts/run_offline_tests.py suite` and `python Backend/scripts/run_offline_tests.py backend`. The runner uses temporary databases, disables live credentials and fails if a test attempts a network connection. The URL matrix mode also writes its audit report to `docs/URL_SCANNER_AUDIT.md`. Run `node --test Frontend/test/qr-decoder.test.cjs`, `node --check Frontend/app.js`, and `python scripts/build_vercel.py` from the project root. Install the local test dependencies before running the suite.

For an additional real PostgreSQL parity check, install `pgembed` and `psycopg[binary,pool]` in a separate local test environment, then run `python Backend/scripts/check_db_parity.py` from the project root. It creates a temporary local PostgreSQL server and SQLite database, tests account and scan operations, persistence after reconnect, concurrent schema initialization and migration. These test-only dependencies are excluded from Vercel. This check does not verify Neon networking or credentials.

On a protected preview with Neon and an email provider configured, verify registration, reset, deletion, history and support across separate requests and cold starts. Check real inbox delivery, file limits, QR fallback, provider consent, and failure states using non-sensitive test data. Deployment readiness alone does not verify these flows.

Rotate keys in the provider dashboard, update the Vercel environment, redeploy, then revoke the old key. Rotate `SECRET_KEY` with the expectation that existing sessions become invalid. Rotate the staff token independently. Keep database backups and test restoration before migration.
