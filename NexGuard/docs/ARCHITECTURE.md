# NexGuard — System Architecture

## 1. Repository Layout

```text
NexGuard/
├── Frontend/                  # Static SPA (HTML/CSS/JS), served by Flask locally and Vercel statically
│   ├── index.html             # Multi-view SPA markup (#home, #file, #url, #qr, #apk, #history, #feedback, #account, #support, #privacy)
│   ├── 404.html               # Branded non-indexed HTTP 404 fallback
│   ├── style.css              # Base layout, tokens, component rules, dark/light themes
│   ├── fx.css                 # Liquid-glass navbar, sliding mover pill, MotionSites Craft visuals
│   ├── fx.js                  # Spring nav mover, 3D carousel, scroll wire timeline, local assistant widget
│   ├── app.js                 # Client routing, capability gating, scan flows, history, complaint builder
│   ├── config.js              # Static/default capability bootstrap (overridden by Flask GET /config.js locally)
│   └── nexguard-share.png     # Local 1200x630 Open Graph / Twitter preview card
├── Backend/
│   ├── main.py                # Flask API server, capability/health endpoints, upload bounds, rate limits, auth
│   ├── db.py                  # SQLite schema & queries (? placeholders)
│   ├── risk_engine.py         # Points model (0-100) and plain-language "Why this result?" builder
│   ├── rules.yar              # YARA pattern rules
│   ├── analyzers/
│   │   ├── file_analyzer.py   # SHA-256, magic bytes, double-ext, bounded archive & Office macro checks
│   │   ├── yara_scan.py       # yara-python scanner wrapper
│   │   ├── apk_analyzer.py    # Static Androguard manifest/cert/permission inspector
│   │   ├── file_hash_reputation.py # Consent-gated CIRCL / MalwareBazaar SHA-256 lookups (never uploads bytes)
│   │   ├── url_analyzer.py    # URL heuristics, local blocklist, opt-in GSB/PhishTank/RDAP lookups
│   │   └── qr_analyzer.py     # OpenCV/Pillow bounded image decoder and QR payload classifier
│   ├── feeds/                 # Offline URL blocklist (blocklist.txt) and updater (update_feeds.py)
│   ├── test_backend.py        # Core API, auth, rate-limit, and privacy integration script
│   ├── test_improvements.py   # 38 unittest regressions for security, limits, QR, complaints, and UI hooks
├── docs/                      # Project documentation (PRD, Architecture, Rules, Design, Tasks, Memory)
├── DEPLOYMENT.md              # Verified $0 Vercel static deployment evaluation and platform constraints
├── vercel.json                # Static Frontend-only deployment config + security headers
└── start_nexguard.bat / stop_nexguard.bat / ensure_backend.ps1 / start-nexguard.ps1
```

## 2. Deployment & Capability Modes

| Mode | Frontend Origin | Backend / Persistence | Binary File / APK Limit | QR Image Handling |
|---|---|---|---|---|
| `local_backend` (default) | Flask serves `Frontend/` on `http://127.0.0.1:8000` | Flask + SQLite (`Backend/nexguard.db`) | `50 MiB` default (`100 MiB` ceiling via `NEXGUARD_MAX_UPLOAD_MB`) | Frontend decodes in-browser (8 MB); 15 MiB server endpoint retained only for legacy local callers |
| `static_demo` (Vercel static) | Static CDN from `Frontend/` via `vercel.json` | None (`API_BASE = ""`) | `0 MiB` (disabled) | Browser decode only; no live API |
| Hosted API | Same-origin static frontend | Neon Postgres via `DATABASE_URL` | 4 MB request ceiling; hosted binary scan stays disabled without a licensed scanning provider | Browser decode only; multipart image body always rejected |

`Frontend/app.js` fails closed on binary uploads whenever `capabilities.capabilitiesConfirmed` is false or `maxUploadMb <= 0`. QR images are decoded locally by `BarcodeDetector` or the bundled jsQR fallback (8 MB client limit); the API receives decoded text only. Local capabilities are injected via Flask `/config.js` (`Cache-Control: no-store`) and `/api/health`.

## 3. Scan Pipelines and Cache Separation

### 3.1 File & APK Upload Pipeline (`scan_upload`)
1. Verify upload capability (`HOSTED_DISABLE_UPLOADS`), filename validity, extension allowlist (`ALLOWED_EXT`), and acquire non-blocking `scan_lock` (`429 SCAN_BUSY` if busy).
2. Save uploaded stream to a random UUID path inside `Backend/uploads_tmp/<uuid4>` (`MAX_CONTENT_LENGTH` allows `MAX_MB` + `1 MiB` multipart overhead, minimum `16 MiB` to cover QR images).
3. Enforce empty (`400 EMPTY_FILE`) and exact byte ceiling (`413 FILE_TOO_LARGE`).
4. Compute SHA-256 and check SQLite cache using owner-, kind-, extension-, double-extension-, and consent-scoped key: `{owner_key}:f:{kind}:{ext}:de{0|1}:{sha}:local|external`.
5. Run bounded structural/archive/macro inspection first (`analyze_file`). If archive safety limits trigger (`stop_deep_scan=True`), YARA and Androguard are skipped (`not_run`) and `_inconclusive_details` reports `ARCHIVE_SAFETY_LIMIT`.
6. Persist metadata only (`db.save`/`db.update`) and delete the temporary file in `finally:`.

When a user explicitly opts into file/APK hash reputation, `file_hash_reputation.lookup_sha256()` sends only SHA-256 to CIRCL hashlookup and MalwareBazaar (the latter only if `MALWAREBAZAAR_AUTH_KEY` is configured). File bytes are not sent. Local and external cache keys are distinct; consented lookup cache expires after `FILE_EXTERNAL_CACHE_HOURS` (default 24), and errors/timeouts force refresh.

### 3.2 URL & QR Pipeline (`run_url_pipeline`, `scan_qr`)
1. The frontend decodes uploaded images and captured camera frames in the browser using `BarcodeDetector` with a bundled jsQR fallback, within an 8 MB image and 16-million-pixel bound. It sends only decoded `content` and the exact external-consent boolean as JSON. Vercel rejects multipart QR bodies regardless of the general binary-upload flag. The legacy local multipart route remains capped at 15 MiB for older local clients. Non-URL content returns `qr_non_url` directly.
2. URL inputs (and QR-decoded HTTP/HTTPS URLs) normalize scheme/netloc/path in `_validate_and_normalize_url`.
3. Cache keys strictly separate non-consented and consented external scans:
   - `{owner_key}:u:{sha256(normal)}:local`
   - `{owner_key}:u:{sha256(normal)}:external`
4. Consented `:external` cache entries expire in `_external_cache_stale()` if any provider timed out/failed, provider credential availability changed, or `Safe Browsing` / `PhishTank` entries are older than `1800s` (30 minutes).

## 4. Database Schema (`Backend/db.py`)

- `users`: `id`, `email` (`NOCASE` unique), `password_hash`, `created_at`.
- `password_resets`: `id`, `user_id`, `otp_hash` (SHA-256), `expires_at`, `used`, `email_key` (SHA-256), `requested_at`.
- `scans`: `id`, `scan_id`, `item_key` (unique), `target_type`, `target_name`, `size_bytes`, `sha256`, `status`, `risk_level`, `risk_score`, `note`, `indicators_json`, `meta_json`, `created_at`, `last_seen_at`, `times_submitted`, `user_id`.
- `complaints` & `complaint_events`: `complaint_ref`, `tracking_token_hash` (SHA-256), `category`, `incident_date`, `suspect_identifier`, `description`, `loss_amount`, `evidence_notes`, `contact_email`, `status`, `status_note`, `scan_id`, `scan_facts_json`, `draft_text`, `user_id`, timestamps, and timeline rows.
- `support_messages`, `feedback`, `admin_audit_logs`, `rate_limits`: SQLite-backed sliding-window rate limits, anonymized feedback counters, and staff audit logs.
