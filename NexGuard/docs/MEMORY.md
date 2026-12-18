# NexGuard — Engineering Memory & Decisions Log

## 1. Settled Architectural Decisions

- **Frontend stays zero-build vanilla HTML/CSS/JS**: Although React/Tailwind design plugins (`vengeance-ui`, `react-bits`) were consulted for interaction patterns (`SpotlightNavbar`, `GlassSurface`, `PillNav`), NexGuard keeps plain `Frontend/` files so Flask serves them directly and Vercel deploys `Frontend/` with zero build pipeline or Node runtime overhead.
- **Upload bounds policy**: Local file/APK default is `50 MiB` (`DEFAULT_MAX_UPLOAD_MB = 50`) with a hard configurable ceiling of `100 MiB` (`MAX_UPLOAD_CEILING_MB = 100`). Historical `700 MB` UI labels were removed because memory, disk, and scan time cannot safely assume `700 MB` across user hardware. QR image uploads stay independent (`QR_MAX_UPLOAD_MB = 15`).
- **Vercel deployment boundary**: `NexGuard/vercel.json` deploys `Frontend/` only in `static_demo` mode (`0 MiB` uploads, disabled server scanning/storage). Platform request limits are never exposed as malware-scan upload limits; no scanning backend or durable SQLite is deployed there.
- **Local vs External URL cache separation**: Cached URL rows append `:local` or `:external` to `item_key` so an unconsented local check can never return external provider claims, and a consented external entry refreshes after `1800s` (30 minutes) to respect Google Safe Browsing freshness requirements.
- **Double-extension cache isolation**: File cache keys include `:de0` / `:de1` (`DOC_THEN_PROGRAM` match) so uploading identical PE bytes as `tool.exe` vs `invoice.pdf.exe` never leaks or hides structural indicators.
- **Archive skip machine code**: When bounded archive inspection stops deep scanning (`stop_deep_scan = True`), `_inconclusive_details` returns `ARCHIVE_SAFETY_LIMIT` (not a missing-engine error).

## 2. Test & Environment Constraints

- **Provider privacy**: Optional file hash lookups are consent-gated; they send SHA-256 only. CIRCL matches are context only; MalwareBazaar is the only configured optional malware-hash source.
- **External API mocking rule**: Tests must patch `urllib.request.urlopen` or `url_analyzer` helpers (`_gsb`, `_phishtank`, `_rdap_domain_age`) and never send test/user URLs to live third-party providers.
- **Test-enforced frontend invariants**: Future edits to `Frontend/index.html`, `Frontend/fx.css`, or `Frontend/style.css` must preserve `<main>` before `<footer class="app-footer">`, a single `id="page-privacy"`, `>= 8` `href="#privacy"` links, `:focus-visible` outlines, `.drop-zone:focus-within`, honeypot field `#supportWebsite`, `#qrDropLimit`, `.nav-mover`, and zero analytics/tracking snippets (`gtag(`, `googletagmanager.com`, `google-site-verification`).
- **Pre-existing dirty working tree**: Workspace modifications across `Backend/`, `Frontend/`, `DEPLOYMENT.md`, and startup scripts remain uncommitted until the user requests a commit or deployment.
