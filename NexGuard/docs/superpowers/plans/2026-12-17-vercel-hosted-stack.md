# NexGuard Vercel Hosted Stack Implementation Plan

> **For agentic workers:** Follow this plan task-by-task. Keep the existing user's uncommitted changes. Do not deploy, commit, or add live provider secrets.

**Goal:** Add a bounded Vercel Python API backed by Neon, hosted email and consent-gated analysis providers while preserving the local SQLite workflow.

**Architecture:** Static Frontend/ remains the output directory. One Vercel Python Function exposes Flask routes in hosted mode. db.py selects a pooled Postgres implementation from DATABASE_URL, otherwise uses local SQLite. Hosted analyzers/providers are isolated from native local analyzers.

**Tech Stack:** Flask, Vercel Python Functions, psycopg 3 pool, Neon Postgres, static HTML/CSS/JS, standard-library file/ZIP parsing, mocked urllib provider calls.

**Spec:** docs/superpowers/specs/2026-12-17-vercel-hosted-stack-design.md

## Global Constraints

- Keep Vercel request body at or below 4 MB; hosted file/APK ceiling at 4 MB.
- Set Python function maxDuration to 60 seconds.
- Never bundle or import ClamAV, YARA, OpenCV, Androguard, native libmagic, local feed packs, or large YARA rules in the hosted function.
- Use only /tmp for transient hosted files and remove every temporary file after success or failure.
- Use Postgres for durable hosted auth, history, complaints, support, feedback, provider cache, and rate limiting.
- Use SQLite only for local development and tests.
- Hosted email uses Brevo or Resend; SMTP is local-only.
- No provider call without explicit consent; no real network calls in tests.
- All SQL remains parameterized; provider keys and user OTPs/complaint text never enter logs.
- No deploy or publish unless the user's Vercel account and external service configuration are available.

## Review Focus

- Multipart overhead at the exact hosted file boundary and malformed/raw request bodies.
- Concurrent OTP consumption and rate-limit updates across serverless instances.
- Duplicate provider submissions, cache scope contamination, and public-submission consent.
- Neon cold starts, pool exhaustion, transient database errors, and transaction rollback.
- SQLite migration failure leaving the source data intact and repeatable migration behavior.

### Task 1: Hosted runtime and routing

**Files:** Create api/index.py, root requirements.txt; modify vercel.json, .vercelignore, Backend/main.py, Backend/requirements.txt.

- [ ] Add explicit hosted profile and function route while preserving local route serving.
- [ ] Set per-function duration and keep static assets under Frontend/.
- [ ] Test import with hosted dependencies only and zero optional API keys.
- [ ] Verify /, /api/health, unknown API route, and 404 routing locally.

### Task 2: Durable database abstraction and migration

**Files:** Modify Backend/db.py; create Postgres schema/migration support and tests; add migration CLI under Backend/scripts/.

- [ ] Preserve SQLite behavior and select a pooled Postgres connection from DATABASE_URL.
- [ ] Implement all current tables, case-insensitive lookups, generated IDs, transactions, rate limits, and cache operations for both dialects.
- [ ] Add an idempotent, dry-run-first one-time SQLite-to-Postgres migration that never mutates the source.
- [ ] Test shared CRUD/auth/OTP/history/support/complaint/feedback/rate-limit behavior on SQLite and mocked Postgres.

### Task 3: Hosted email providers

**Files:** Create Backend/email_providers/; modify OTP/support callers in Backend/main.py; add provider tests and environment docs.

- [ ] Implement Brevo, Resend, and local-only Gmail SMTP behind one send_email(to, subject, text) interface.
- [ ] Hosted missing/invalid provider settings return accurate not-configured/delivery errors.
- [ ] OTP, registration, deletion, support, and complaint notifications use the selected provider without logging codes or keys.
- [ ] Mock API requests; test success, timeout, rate limit, misconfiguration, and safe failure.

### Task 4: Bounded hosted uploads and local/hosted analyzer split

**Files:** Create hosted analyzer modules; modify Backend/main.py, upload handlers, Frontend/app.js, Frontend/index.html; add focused tests.

- [ ] Enforce 4 MB request body and file ceiling; use raw body uploads in hosted mode and preserve multipart local behavior.
- [ ] Return the exact hosted file-limit message and a clear hosted APK-specific over-limit message.
- [ ] Keep local YARA/Androguard/oletools/OpenCV paths available, but never import/package them in hosted mode.
- [ ] Implement static ZIP/manifest/APK metadata and selected lightweight document/PDF/magic checks only when bundle constraints allow.
- [ ] Ensure random /tmp filenames, no execution, archive limits, and finally cleanup.

### Task 5: Browser QR decoding

**Files:** Modify Frontend/app.js, Frontend/index.html; vendor jsQR with its license; update QR route/tests.

- [ ] Decode with BarcodeDetector and a first-party jsQR fallback.
- [ ] Enforce an 8 MB image size before browser decoding; send decoded text only.
- [ ] Remove server-side QR image uploads from hosted mode and show a clear decode-unavailable state.
- [ ] Unit-test decoder selection/fallback and assert the API receives no image bytes.

### Task 6: Provider registry, policies, cache and adapters

**Files:** Create Backend/analyzers/providers/; modify file hash and URL scan integration, capability endpoint, and frontend consent/report UI; add mocked tests.

- [ ] Implement common result shape and statuses: ok, not_configured, skipped_no_consent, rate_limited, quota_exhausted, timed_out, failed, not_run.
- [ ] Add key-gated adapters for MetaDefender, CIRCL, MalwareBazaar, VirusTotal hash-only, Hybrid Analysis, Safe Browsing/Web Risk, Cloudflare URL Scanner or URLScan.io, OTX, AbuseIPDB, and retain local URL feeds/heuristics.
- [ ] Require explicit separate consent for file bytes, hash-only lookups, URL reputation, and public submissions.
- [ ] Add per-provider timeout, bounded retry/backoff, circuit breaker, daily budgets, concurrent request deduplication, and Postgres cache keyed by provider + input + consent scope.
- [ ] Make provider errors, rate limits, quota exhaustion, or no-key outcomes inconclusive, never safe.
- [ ] Mock all external HTTP and verify zero network calls when consent is false.

### Task 7: Deployment documentation and operational checks

**Files:** Create docs/VERCEL_DEPLOYMENT.md; update Backend/README.md, DEPLOYMENT.md, .vercelignore, vercel.json.

- [ ] Document the exact 4 MB/60-second constraints, pooled Neon setup, email providers, key/term limitations, data flows, disabled local engines, rotation, and the container upgrade path.
- [ ] Add a safe local deployment smoke script; do not print environment values.
- [ ] Check bundle include/exclude lists and confirm no local DB, local feed, user data, or secrets are packaged.
- [ ] Run all backend suites, hosted adapter tests, Python compile, Node syntax, Vercel build/deployment preview checks.
- [ ] Record which requirements remain unverified without owner Vercel/Neon/email/provider access.

## Acceptance Criteria

1. Static site plus API route builds and can run with zero provider API keys.
2. Auth, OTP, delete account, history, support, feedback, complaints, and rate limits persist across instances when Neon is configured.
3. Brevo/Resend delivers through configured credentials; Gmail SMTP is rejected in hosted mode.
4. Hosted request limit is 4 MB; ≤4 MB file scans use MetaDefender only after file-upload consent; larger files/APKs have clear messages.
5. CIRCL/MalwareBazaar/optional VirusTotal hash-only checks send SHA-256 only after hash consent.
6. URL checks preserve local heuristics/feeds and run configured external services only after URL consent.
7. Browser QR image decode sends only decoded text.
8. Hosted bundle excludes ClamAV, YARA, OpenCV, Androguard, native magic, and local rule/feed packs.
9. Provider result states, public-visibility consent, caching, quotas, timeouts, and failures are explicit and tested.
10. All provider HTTP tests are mocked; no real user data is sent during test runs.
11. Existing test_improvements.py and test_backend.py, new provider/database/email/QR tests, Python compile, and Node syntax pass.
12. docs/VERCEL_DEPLOYMENT.md is complete and the production deployment is verified only after owner Vercel configuration is available.
