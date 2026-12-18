# NexGuard — Engineering, Security & Operational Rules

## 1. Execution and Handling Safety
- Never execute, open, install, or render uploaded files, `.apk` packages, or archive members.
- Never fetch, crawl, screenshot, or follow redirects on submitted URLs or decoded QR payloads.
- Always read uploaded archives (`zip`, `jar`, `apk`, `docx`, `xlsx`, `pptx`, `docm`, `xlsm`, `pptm`, `tar`, `gz`) in bounded streaming memory without extracting members to disk.
- Keep archive inspection bounds enforced (`ARCHIVE_MAX_ENTRIES=2000`, `ARCHIVE_MAX_UNCOMPRESSED_MB=2048`, `ARCHIVE_MAX_RATIO=100`, `ARCHIVE_MAX_DEPTH=2`, `ARCHIVE_SCAN_SECONDS=5.0`, `ARCHIVE_NESTED_MAX_MB=16`) and skip deep scanners (`not_run` -> `ARCHIVE_SAFETY_LIMIT`) if exceeded.
- Keep temporary uploads strictly under `Backend/uploads_tmp/` with random `uuid4().hex` filenames, never user-supplied filenames, and always remove them in `finally:` blocks (plus orphan sweep at server startup).

## 2. Upload Bounds and Deployment Honesty
- Local default file/APK limit is `50 MiB` (`DEFAULT_MAX_UPLOAD_MB = 50`); hard configurable ceiling is `100 MiB` (`MAX_UPLOAD_CEILING_MB = 100`). Do not clamp higher env values above `100 MiB`.
- Decode QR images in the browser with the bundled jsQR fallback; enforce an 8 MB client image limit and never send image bytes to Vercel. The legacy local multipart API remains independently limited to 15 MiB.
- Never advertise `700 MB`, and never use Vercel Functions' `4.5 MB` body limit as a malware scanning upload limit.
- Hosted/static Vercel deployments (`vercel.json`) must advertise `0 MB` (`maxUploadMb: 0`, `qrMaxUploadMb: 0`), disable file/APK binary upload controls in the UI, and reject multipart binary endpoints server-side (`403 BINARY_UPLOADS_DISABLED`). QR image selection is local browser decoding, not a binary upload capability.
- Client UI must derive upload limits exclusively from confirmed backend capabilities and fail closed if unconfirmed.

## 3. Verdicts, Coverage, and Honesty
- Never present "No detection" as proof of safety. Partial checks must carry `partial_result: true` and explain what did not run.
- Preserve strict state separation across `completed`, `warning_found`, `unavailable`, `timed_out`, `failed`, and `not_run`. A skipped or unavailable engine must never render as clean.
- Keep structural indicators (such as `extension_mismatch`, double extensions, archive flags, and APK permissions) visible when YARA is unavailable or skipped.
- Never cache `inconclusive` or `scan_error` scans as valid hits, and never let `:local` URL cache entries serve consented `:external` requests (or vice versa).

## 4. Privacy, Consent, and Secrets
- External URL lookups (`GSB_API_KEY`, `PHISHTANK_API_KEY`, RDAP) must default to `off` and run only when explicit `allow_external_lookups === true` consent is provided.
- File/APK hash lookups must default to `off`, use explicit multipart consent, and transmit only SHA-256. CIRCL matches are known-file catalog context; only MalwareBazaar matches produce a known-malware hash finding.
- Never place API keys, `SECRET_KEY`, `SMTP_APP`, or `NEXGUARD_ADMIN_TOKEN` in `Frontend/`, `/config.js`, `/api/health`, API error messages, or logs. Scrub provider keys from exception strings via `_scrub_provider_keys`.
- Block submissions containing credential patterns (OTPs, PINs, passwords, CVVs, Luhn-valid card numbers) on complaint, support, and feedback endpoints.
- Keep complaint tracking tokens one-time (`SHA-256` stored only), enforce honeypot and rate limits across public forms, and run retention cleanup (`COMPLAINT_RETENTION_DAYS`, `FEEDBACK_RETENTION_DAYS`, 90-day scan pruning).
- Keep Google Analytics and Google Search Console disabled until a real HTTPS production domain and user consent flow exist.

## 5. Verification & Code Quality
- Use parameterized `?` SQLite queries only (`Backend/db.py`).
- Respect accessibility requirements (`:focus-visible` outlines, `4.5:1` minimum contrast, `>= 44px` interactive controls, `prefers-reduced-motion`, `prefers-reduced-transparency`).
- Run `python -m py_compile`, `node --check`, `Backend/test_improvements.py`, and `Backend/test_backend.py` after final edits before claiming completion.
