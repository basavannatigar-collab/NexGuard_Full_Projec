# NexGuard Vercel Hosted Stack Design

## Intent

Provide a $0-capable Vercel deployment that serves the existing static NexGuard frontend and a bounded Python API, while keeping the richer local analysis mode available on desktop. The hosted mode must remain explicit about unconfigured providers and must never imply that a failed or absent provider found a clean result.

## Goals

- Keep Frontend/ as the static site and expose the existing Flask API routes through a Vercel Python Function with a 60-second maximum duration.
- Cap hosted request bodies at 4 MB and hosted file/APK analysis at no more than 4 MB; reject larger uploads clearly. Local limits and tools remain unchanged.
- Use Postgres from DATABASE_URL in Vercel and SQLite locally, preserving accounts, OTP challenges, history, support, complaints, feedback, provider cache, and rate limits across serverless instances.
- Use Brevo or Resend API mail in hosted mode and Gmail SMTP only in local mode.
- Load only a small hosted dependency set; do not package or import YARA, ClamAV, OpenCV, Androguard, native libmagic, local feed bundles, or large rule packs in the hosted function.
- Keep existing URL heuristics, add opt-in provider adapters with transparent result states, and never make provider calls without explicit consent.
- Decode QR images in the browser through BarcodeDetector and the first-party jsQR fallback; send only decoded text to the API.
- Keep API keys out of the frontend and logs; mock external network calls in tests.

## Non-goals

- Dynamic execution, installation, detonation, or sandboxing of uploaded content.
- VirusTotal scraping or claims of 100+ vendor coverage.
- Automatic government-portal filing, OTP collection, or submission of complaints.
- Deploying or publishing without the project owner’s Vercel access and production configuration.
- Treating a no-match, timeout, quota limit, or missing key as proof of safety.

## Approaches considered

1. Static Vercel frontend only: smallest bundle and simplest operations, but cannot provide the requested accounts, email, history, provider calls, or persisted complaints. This remains the safe fallback when no hosted database is configured.
2. Vercel Python Function + Neon Postgres: selected because it preserves Flask route behavior, provides durable shared state, and can use a small serverless dependency set. Hosted binary input is capped and all provider integrations remain optional and consent-gated.
3. Vercel frontend + separate container worker: best fit for large files, native scanners, and long jobs, but requires another host and operational configuration. Keep as a documented upgrade path, not part of this $0 implementation.

## Architecture

- Frontend/ remains the static build output. Vercel routes /api/* to api/index.py and serves all other files from Frontend/.
- api/index.py imports the same Flask app but enables an explicit hosted profile before importing analyzers. Hosted imports must not load native/local-only engines.
- Backend/db.py selects a Postgres pool when DATABASE_URL exists and SQLite otherwise. A one-time migration imports the current SQLite schema/data into Postgres without deleting or modifying the source database.
- Hosted tables use parameterized queries and durable database-backed rate limits/caches. Database connections are acquired from a small pool and released per request.
- A shared email-provider interface selects Brevo or Resend in hosted mode; SMTP is rejected in hosted mode.
- Provider adapters return {provider,status,verdict,summary,details,latency_ms,data_sent,cached}. Missing keys return not_configured; no-consent checks return skipped_no_consent; errors never yield a safe verdict.
- A provider registry exposes configuration booleans and published limits without exposing keys.
- Hosted file requests use a raw binary body so a 4 MB file does not exceed the 4 MB request limit due to multipart overhead. Existing multipart behavior remains for local requests.
- QR image bytes are decoded only in the browser; the backend receives only decoded content and the consent boolean.

## Security and privacy constraints

- Local and external cache identities are separate; provider identity and consent scope are part of external cache keys.
- Provider calls have explicit opt-in, bounded timeouts, bounded retries, daily/per-provider budget controls, and a circuit breaker. Tests mock all provider HTTP calls.
- File-upload consent must clearly disclose that file bytes go to MetaDefender; hash-only consent must state that only SHA-256 is sent.
- Public sandbox submissions (such as Hybrid Analysis or Cloudflare URL Scanner) require a separate disclosure and opt-in before any submission.
- Provider secrets, OTPs, full complaint text, and sensitive scan payloads are never logged.
- Local filesystem use in the hosted function is restricted to random-name /tmp scratch files that are removed in finally blocks.
- Hosted 413 responses state: This deployment supports files up to 4 MB. Run NexGuard locally for larger files.
- Files larger than the hosted APK limit state: APK files above 4 MB require the local backend.
- No API key, missing provider, timeout, rate limit, or error may be represented as a clean scan.

## Owner configuration and verification

The project owner must provide/configure a Vercel project and deployment, pooled Neon DATABASE_URL, verified Brevo/Resend sender and API key, and only the third-party provider keys they choose to enable. Keys are entered in the deployment environment, never committed. Without those external resources, local tests can verify mocked behavior and not_configured states, but cannot prove delivery or a real production Vercel deployment.
