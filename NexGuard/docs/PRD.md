# NexGuard — Product Requirements Document (PRD)

## 1. Product Purpose

NexGuard is a local-first security inspection workspace and incident report preparation tool. Users inspect suspicious files, Android APKs, URLs, and QR codes through bounded static analysis, review transparent per-check coverage, and prepare editable factual scam reports for official reporting portals.

"No threat detected" is never presented as proof of safety. NexGuard does not guarantee 100% malware detection, execute uploaded files, or submit complaints on the user's behalf.

## 2. Target Users and Usage Modes

- **Everyday users / students**: Check unexpected attachments, shortened or lookalike URLs, QR codes from messages/flyers, and sideloaded `.apk` files before trusting them.
- **Analysts / local operators**: Run NexGuard locally at `http://127.0.0.1:8000` with YARA, Androguard, OpenCV, optional hash reputation lookups, and refreshed offline URL threat feeds.
- **Static demo visitors (Vercel)**: Browse the UI on Vercel (`static_demo`), inspect sample report layouts via `?preview`, and draft/copy/download plain-text scam reports locally without uploading files or sending personal data to a server.

## 3. Core Features and Requirements

### 3.1 File Scanner (`#file`, `/api/scan/file`)
- Inspects documents, archives, scripts, and executables up to the backend-confirmed limit (local default `50 MiB`, hard configurable ceiling `100 MiB`, `0 MiB` / disabled in hosted static mode).
- Runs local SHA-256 hashing, magic-byte vs extension mismatch detection, double-extension detection (for example `.pdf.exe`), bounded archive header inspection (ZIP/TAR/GZ/OOXML), Office macro checks (`oletools` or OOXML fallback), and YARA rules (`Backend/rules.yar`). Optional hash reputation sends only SHA-256 when explicitly enabled.
- Optional SHA-256 reputation lookup is off by default. With explicit opt-in, sends the digest only (never file bytes) to CIRCL hashlookup and, if configured, MalwareBazaar. CIRCL results are catalog context, not a malware verdict.

### 3.2 APK Analyzer (`#apk`, `/api/scan/apk`)
- Accepts `.apk` packages statically without installation or execution.
- Extracts package name, version, `min_sdk`/`target_sdk`, signing certificate SHA-256 fingerprint, `android:debuggable`, exported components, and sensitive permissions via Androguard alongside YARA checks.

### 3.3 URL Scanner (`#url`, `/api/scan/url`)
- Parses and normalizes HTTP/HTTPS links and checks structural/lookalike heuristics (punycode, raw IPv4, brand lookalikes, shorteners, suspicious ports/query redirects, unencrypted HTTP) plus the offline URL blocklist (`Backend/feeds/blocklist.txt`).
- Never visits, fetches, or renders submitted URLs.
- Supports optional external lookups (Google Safe Browsing API v4, PhishTank, and RDAP domain registration age) strictly behind an unchecked-by-default explicit user opt-in checkbox.

### 3.4 QR Code Scanner (`#qr`, `/api/scan/qr`)
- Supports browser-side QR image and camera decoding with `BarcodeDetector` plus a bundled jsQR fallback; image limit is 8 MB and image bytes are never uploaded. Hosted API rejects multipart QR image bodies.
- Classifies payloads (URL, `WIFI:`, `mailto:`, `tel:`, `sms:`, vCard, plain text) and routes URL payloads through the shared URL pipeline using the user's explicit external-lookup consent flag. Non-URL payloads are displayed safely without being passed to URL reputation lookups.

### 3.5 Coverage, Risk Scoring, and Verdicts
- Distinct statuses: `threat_detected`, `warnings_found`, `no_detection` (with `partial_result: true` when optional checks were skipped or unavailable), `inconclusive` (with reason codes such as `ENGINE_UNAVAILABLE`, `ARCHIVE_SAFETY_LIMIT`, `ENGINE_TIMEOUT`, `MISSING_THREAT_FEED`), `scan_error`, and `qr_non_url`.
- Risk score spans `0–100` mapped to `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, or `UNDETERMINED`, accompanied by per-engine coverage cards (`completed`, `warning_found`, `unavailable`, `timed_out`, `failed`, `not_run`) and plain-English "Why this result?" explanations.

### 3.6 Accounts, Private History, Feedback, and Complaint Drafts
- **Accounts (`#account`)**: Email/password registration and login backed by `nexguard_session` HttpOnly cookies and a 3-step password-reset OTP flow (SHA-256 hashed OTPs, 1-hour expiry).
- **Private Scan History (`#history`)**: Signed-in users view and delete their own past scans (with local vs external lookup scope labels); guests keep tab-only in-memory history.
- **Feedback Dashboard (`#feedback`)**: Records false-positive/false-negative/UX feedback separately from scan verdicts and displays anonymized aggregate metrics.
- **Support & Scam Complaint Workspace (`#support`, `#privacy`)**: Generates an editable factual incident draft separating verified NexGuard scan facts from user-reported claims, blocks pasted passwords/PINs/OTPs/CVVs/card numbers, returns a one-time hashed tracking token when server persistence is enabled, provides a `DELETE` erasure option, and exposes staff triage (`/api/admin/complaints`) only with `NEXGUARD_ADMIN_TOKEN`.

## 4. Explicit Non-Goals

- No file or APK sandboxing/dynamic detonation.
- No VirusTotal scraping or "100+ antivirus engines" marketing claims.
- No automatic submission of scam reports to cybercrime authorities or government OTP collection.
- No hosted binary scanning in the current Vercel static deployment; uploads remain disabled until a separately managed scanning backend exists.
