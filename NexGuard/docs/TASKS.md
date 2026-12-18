# NexGuard — Tasks & Release Checklist

## 1. Completed Implementation Phases

- [x] **Core Scanners & Auth**: File, APK, URL, and QR scanners; account registration/login; SHA-256 OTP password reset; private scan history.
- [x] **Bounded Archive & Macro Safety**: Streaming ZIP/TAR/GZ/OOXML limits (entries, uncompressed size, single/aggregate ratio, depth 2, timeout budget), `oletools` + OOXML fallback macro inspection, and `ARCHIVE_SAFETY_LIMIT` handling.
- [x] **External Lookup Consent & Provider Honesty**: Unchecked-by-default opt-in consent across URL, QR image upload, and QR camera flows; `:local` vs `:external` cache isolation; 30-minute refresh check for external reputation entries; distinct `not_run` / `unavailable` / `timed_out` / `failed` / `completed` / `warning_found` states.
- [x] **Incident Report Workspace & Abuse Hardening**: Editable factual drafts separated from scan facts, pasted secret/OTP/card blocker, honeypot, SQLite rate limits, staff audit log, retention cleanup, and one-time hashed tracking tokens.
- [x] **Metadata, 404, Privacy Policy & Forms**: Hash-route titles, local Open Graph preview (`nexguard-share.png`), `Frontend/404.html`, `#privacy` notice & form links, analytics/Search Console kept disabled pending verified production domain.
- [x] **Upload Limits & Static Deployment Split**: Local default `50 MiB`, hard ceiling `100 MiB`, independent QR `15 MiB` limit, Vercel static-only `0 MiB` enforcement (`vercel.json`, `.vercelignore`), removal of all stale `700 MB` text.
- [x] **Liquid-Glass UI Redesign**: Sticky liquid-glass header bar, pointer spotlight, spring-moving active pill (`liquidNavMover`), dark/light glass tokens, hero canvas palette refresh, and accessibility/reduced-transparency fallbacks.
- [x] **Project Documentation**: Created `docs/` (`PRD.md`, `ARCHITECTURE.md`, `RULES.md`, `DESIGN.md`, `TASKS.md`, `MEMORY.md`).

## 2. Verification Commands

Run from `NexGuard/Backend/`:

```powershell
node --check ..\Frontend\app.js
node --check ..\Frontend\fx.js
node --check ..\Frontend\config.js
.\venv\Scripts\python.exe -m py_compile main.py db.py risk_engine.py analyzers\*.py test_improvements.py
.\venv\Scripts\python.exe test_improvements.py
.\venv\Scripts\python.exe test_backend.py
```

Latest verified status:
- `test_improvements.py`: `Ran 38 tests in 6.429s — OK`.
- `test_backend.py`: exit code `0` (`ALL GOOD`).

## 3. Remaining / Pre-Release Verification

- [ ] **Browser Visual Walkthrough**: Open `http://127.0.0.1:8000` (desktop `1440px` and mobile `<= 900px`), hard-refresh (`Ctrl+F5`), and verify liquid-glass nav mover hover/click/focus transitions in both Dark and Light themes plus `?preview` layouts.
- [ ] **Public Launch Prerequisites (if hosting publicly later)**:
  - Provision durable external DB (such as Neon Postgres) before enabling hosted accounts or complaint persistence.
  - Set `SECRET_KEY`, `SESSION_COOKIE_SECURE=true`, `ALLOWED_ORIGIN`, `NEXGUARD_ADMIN_TOKEN`, `NEXGUARD_TRUST_PROXY`, and `MAIL_DEV_OTP=0`.
  - Configure canonical URLs, owner privacy contact details, and non-commercial/Web Risk licensing review as documented in `DEPLOYMENT.md`.
