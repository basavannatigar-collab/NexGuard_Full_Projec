# NexGuard $0 Vercel Deployment Evaluation

> **Status correction (2026-12-18):** This document's original assessment below describes an earlier static-only Vercel configuration. The current checkout has a Flask Python Function in `api/index.py`, a frontend copy build to `public/`, Postgres selection through `DATABASE_URL`, and hosted binary uploads disabled by default. The earlier “implemented static Vercel frontend” statements are historical and must not be used as the present deployment description. See [docs/VERCEL_DEPLOYMENT.md](docs/VERCEL_DEPLOYMENT.md) for the current code-backed status and remaining blockers. No live Vercel deployment has been verified.

**Access date:** 2026-12-16

**Implemented deployment mode:** Static Vercel frontend (`vercel.json` serving `Frontend/` only) with explicit `NEXGUARD_CAPABILITIES` flags; full scanning, SQLite storage, and private complaint tracking remain on the local desktop backend (`http://127.0.0.1:8000`).

---

## 1. Platform & Provider Findings (Verified 2026-12-16)

### 1.1 Vercel Hobby Plan Commercial-Use & Usage Terms
- **Non-commercial restriction:** Vercel Hobby is restricted strictly to personal, non-commercial use (*"You shall only use the Services under a Hobby plan for your personal or non-commercial use"*). Commercial products, business sites, or revenue-generating services require a Pro plan or higher.
- **Monthly quotas (Hobby):** 100 GB Fast Data Transfer, 10 GB Fast Origin Transfer, 1,000,000 Function Invocations, 4 hours Active CPU, 360 GB-hrs Provisioned Memory, 1 concurrent build, 45 min max build time. Exceeding Hobby limits can pause the project until the cycle resets.
- **Sources:**
  - Vercel Hobby Plan docs: <https://vercel.com/docs/plans/hobby> (accessed 2026-12-16)
  - Vercel Terms of Service / Fair Use: <https://vercel.com/legal/terms> (accessed 2026-12-16)

### 1.2 Vercel Functions Limits (Body Size, Duration, Memory, Bundle, `/tmp`)
- **Request & response body size:** Capped at **4.5 MB** for Vercel Functions (the 20 MiB beta via `VERCEL_SUPPORT_LARGE_REQUEST_BODY=1` requires 4 GB Performance memory, which is not user-configurable on Hobby). NexGuard's local file/APK upload scanner uses a conservative **50 MiB** default (`DEFAULT_MAX_UPLOAD_MB = 50`, hard configurable ceiling `100` MiB), while QR image uploads use an independent **15 MiB** local limit.
- **Execution duration & memory:** Fluid Compute defaults to **300s** execution timeout on Hobby (longer tiers up to 800s / 30 min beta apply to Pro/Enterprise). Hobby memory is fixed by the platform (no 4 GB Performance tier override).
- **Bundle size:** Standard Python Functions have a **500 MB** uncompressed bundle limit (5 GB requires the Large Functions beta `VERCEL_SUPPORT_LARGE_FUNCTIONS=1`).
- **Temporary storage & filesystem:** Outside `/tmp` (up to **500 MB** instance-local scratch space), the deployment filesystem is **read-only**. `/tmp` is ephemeral, not shared across concurrent instances, and wiped when an instance stops.
- **Sources:**
  - Vercel Functions Limitations: <https://vercel.com/docs/functions/limitations> (accessed 2026-12-16)
  - Vercel Python Runtime: <https://vercel.com/docs/functions/runtimes/python> (accessed 2026-12-16)
  - Vercel Function Duration: <https://vercel.com/docs/functions/configuring-functions/duration> (accessed 2026-12-16)

### 1.3 Backend Python Dependencies & Runtime Fit
- **Python runtime:** Vercel Functions support Python **3.12** (default), **3.13**, and **3.14**.
- **Dependency footprint & native daemons:**
  - NexGuard's local `Backend/requirements.txt` includes `opencv-python-headless` (`cv2` + `numpy` + `numpy.libs` + `PIL` total >190 MB in the local `venv`), `androguard`, `yara-python`, `oletools`, `qrcode`, `flask`, and `waitress`, plus `Backend/feeds/blocklist.txt` (~63.5 MB on disk).
  - File/APK scanning also uses an in-process `threading.Lock()` (`scan_lock`) and writes uploads to `uploads_tmp/`, which cannot coordinate across serverless instances or scan >4.5 MB uploads.

### 1.4 SQLite Durability in Serverless Functions
- **Not durable:** Hosting `nexguard.db` as a local file inside a Vercel Function fails because the deployment bundle is read-only and `/tmp` is ephemeral per instance. User accounts, scan history, `rate_limits`, `complaints`, `complaint_events`, and `admin_audit_logs` would be lost or split inconsistently across instances.

### 1.5 Free Database / Storage Options, Quotas, Backups & Personal Data
*(Evaluated for any future hosted API; not enabled in the $0 static Vercel deployment.)*

| Service | Free Tier Quotas | Pausing / Eviction | Backups / History |
|---|---|---|---|
| **Neon Postgres** (Vercel Marketplace) | 1 GB storage/project (20 GB across up to 100 projects), 100 CU-hrs/month, 5 GB egress/month, 10 branches | Does **not** pause/delete for inactivity; compute scales to zero after 5 min idle (~300–500 ms wake) | No automated scheduled backups on Free; 1 manual snapshot; 6-hour PITR history (1 GB cap) |
| **Upstash Redis** (Vercel Marketplace) | 1 database, 250 MB storage, 500K commands/month, 10 GB bandwidth/month, 10 MB max request | Dual memory + disk persistence; idle keys evict from RAM to disk without deletion | Managed persistence on disk; quota errors when 500K commands/month or 250 MB exceeded |

- **Personal data that would be stored if a cloud database were enabled:**
  - `users`: `email`, `password_hash`
  - `password_resets`: `email_key` (SHA-256), `otp_hash` (SHA-256)
  - `scans`: user-submitted `target_name` (URL or filename), `sha256`, indicators
  - `complaints` & `complaint_events`: `suspect_identifier`, `description`, `incident_date`, `loss_amount`, `evidence_notes`, `contact_email`, `tracking_token_hash` (SHA-256), staff `status_note`
  - `support_messages`: `name`, `email`, `topic`, `message`
  - `rate_limits`: client IP (`rl_key`) and SHA-256 hashed complaint references
- **Sources:**
  - Neon Plans & Limits: <https://neon.com/docs/introduction/plans> (accessed 2026-12-16)
  - Neon Scale-to-Zero / Auto-suspend: <https://neon.com/docs/introduction/auto-suspend> (accessed 2026-12-16)
  - Upstash Redis Pricing & Limits: <https://upstash.com/docs/redis/overall/pricing> (accessed 2026-12-16)
  - Upstash Persistence: <https://upstash.com/docs/redis/features/persistence> (accessed 2026-12-16)

### 1.6 External Threat-Lookup Service Terms
| Service | Commercial / Non-Commercial Terms | Key Operational Constraints | Source (accessed 2026-12-16) |
|---|---|---|---|
| **Google Safe Browsing API v4** | **Non-commercial use only** (commercial apps must use Google Cloud Web Risk API) | Attribution required; cautious wording (*suspected/may be*); cannot treat URL as unsafe unless refreshed within 30 min | <https://developers.google.com/safe-browsing/v4/usage-limits> |
| **OpenPhish Community Feed** | **Non-commercial use only** (commercial SOC/apps require paid tiers) | Use documented feed format only | <https://openphish.com/terms.html> |
| **Phishing.Database** | **MIT License** | Provided "as is" without warranty | <https://github.com/mitchellkrogza/Phishing.Database/blob/master/LICENSE> |
| **URLhaus (abuse.ch)** | Community / analyst threat-sharing feed; `ABUSECH_AUTH_KEY` supported | Follow abuse.ch / Spamhaus data and submission policies | <https://urlhaus.abuse.ch/api/> |
| **PhishTank (Cisco Talos)** | Commercial and non-commercial permitted under Cisco terms | Descriptive `User-Agent` required; hourly rate limits enforced | <https://phishtank.net/api_info.php>, <https://phishtank.net/terms.php> |
| **RDAP (Domain Age)** | Governed by IANA bootstrap & per-registry/registrar ToS/AUP | Rate-limited; bulk scraping prohibited; personal registrant fields redacted under GDPR/ICANN | <https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml> |
| **CIRCL hashlookup** | Free, best-effort; data is CC-BY | SHA-256 lookup returns known-file catalog context, not malware verdict; NexGuard sends hash only after opt-in | <https://www.circl.lu/services/hashlookup/> |
| **MalwareBazaar Community API** | Free under fair-use principles; business/for-profit needs may require paid subscription | Auth key required; NexGuard sends SHA-256 only after opt-in and never uploads file bytes | <https://bazaar.abuse.ch/api/>, <https://bazaar.abuse.ch/faq/> |

---

## 2. Implemented Architecture & Capability Flags

Because the current project uses a local stateful Flask backend and does not provide a hosted scanning service or durable database, NexGuard deploys to Vercel **strictly as a static frontend (`static_demo`)** via `NexGuard/vercel.json` (`outputDirectory: "Frontend"`) and `NexGuard/.vercelignore` (excluding `Backend/`). In `static_demo` mode, `maxUploadMb` is `0` MiB and binary scanning is disabled.

**Vercel project setup for this repository:** the Git repository root is the parent of the `NexGuard/` application directory. In Vercel Project Settings → Build and Deployment → Root Directory, set the Vercel project Root Directory to `NexGuard`. The `outputDirectory: "Frontend"` path in `vercel.json` is relative to that project root. Vercel documents this monorepo setting in its [Root Directory guide](https://vercel.com/docs/monorepos) (reviewed 2026-12-17).

### Capability Matrix
| Capability Flag | Static Vercel Demo (`static_demo`) | Local Desktop Backend (`local_backend`) | Separate Hosted Backend (optional future) |
|---|---|---|---|
| `fileScan` / `apkScan` | `false` (`0` MiB; disabled, local guidance shown) | `true` (`NEXGUARD_MAX_UPLOAD_MB`, `50` MiB default, `100` MiB hard ceiling) | `false` if `NEXGUARD_DISABLE_BINARY_UPLOADS=1` (server returns `403 BINARY_UPLOADS_DISABLED`) |
| `urlScan` / `qrScan` | `false` (no live API) | `true` | `true` (`qrImageUpload` disabled if uploads disabled) |
| `complaintsLocalDraft` | `true` (browser-only preview + `.txt` download) | `true` | `true` |
| `complaintsSubmit` / `accounts` / `support` / `feedback` | `false` (disabled; no durable DB) | `true` (SQLite) | `false` when `NEXGUARD_PERSISTENCE_MODE=none` or `NEXGUARD_DISABLE_COMPLAINTS_STORAGE=1` (server returns `503 PERSISTENCE_UNAVAILABLE`) |

Feedback summaries expose aggregate category counts only. Individual feedback notes are credential-filtered and pruned using `NEXGUARD_FEEDBACK_RETENTION_DAYS` (default 90 days, clamped to 1–365); configure this alongside the other privacy retention settings.

### Data Flow & Security Boundaries
- **Static Vercel deployment:** All static assets are served from `Frontend/` with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/config.js`. No user files, URLs, accounts, or complaint reports leave the browser. Only loopback `?api=` overrides (`localhost`, `127.0.0.1`, `::1`) or same-origin URLs are accepted by `app.js` to prevent open-API-redirect phishing.
- **Local desktop backend (`http://127.0.0.1:8000`):** Serves `/config.js` and `/api/health` with live `capabilities`, enforces server-side caps, stores hashed tracking tokens and SQLite data locally, and runs YARA/Androguard static checks locally.

### Server Environment Variables (Values Never Committed)
- `SECRET_KEY`: Long random session signing secret.
- `SESSION_COOKIE_SECURE`: Set `true` behind HTTPS/TLS termination; keep unset for local HTTP.
- `ALLOWED_ORIGIN`: Exact `https://...` or `http://...` frontend origin when serving frontend separately (wildcard `*` is ignored).
- `NEXGUARD_ADMIN_TOKEN`: Minimum 16-char random secret for `/api/admin/*` routes.
- `NEXGUARD_DEPLOYMENT_MODE`, `NEXGUARD_MAX_UPLOAD_MB`, `NEXGUARD_DISABLE_BINARY_UPLOADS`, `NEXGUARD_PERSISTENCE_MODE`, `NEXGUARD_DISABLE_COMPLAINTS_STORAGE`: Optional server capability overrides.
- `NEXGUARD_COMPLAINT_RETENTION_DAYS`: Complaint retention period in days (`1`–`365`, default `90`).
- `GSB_API_KEY`, `PHISHTANK_API_KEY`, `PHISHTANK_USER_AGENT`, `ABUSECH_AUTH_KEY`, `MALWAREBAZAAR_AUTH_KEY`: Optional external threat-lookup credentials (non-commercial restriction applies to GSB and OpenPhish community feed). `MALWAREBAZAAR_AUTH_KEY` enables only the consent-gated SHA-256 lookup; it does not enable file uploads.

If you enable the Flask backend in a production environment, set `NEXGUARD_DEPLOYMENT_MODE=production`, a stable `SECRET_KEY` (32+ characters), and `SESSION_COOKIE_SECURE=true`. Production startup now refuses to continue without those settings and rejects `DEBUG=1` / `FLASK_DEBUG=1`. When SQLite persistence is enabled, configure SMTP for account recovery and a random 32+ character `NEXGUARD_ADMIN_TOKEN` for complaint staff access, or explicitly disable complaint storage. This validation does not make SQLite suitable for multi-instance/serverless deployment.

### Metadata & Social Previews (Before Public Launch)
- Current domain-independent tags in `Frontend/index.html` (`title`, `description`, `og:*`, `twitter:*`) use local preview image `Frontend/nexguard-share.png` (`1200x630`), and `Frontend/app.js` updates `document.title` across hash routes (`#file`, `#url`, etc.). Hash fragments are not sent to social crawlers and do not guarantee separate search-engine indexing.
- **Required once your real production domain is known:** add `<link rel="canonical" href="https://<your-domain>/">`, `<meta property="og:url" content="https://<your-domain>/">`, and update `og:image` and `twitter:image` to `https://<your-domain>/nexguard-share.png` (many social link scrapers require absolute `https://` image URLs). Never use `127.0.0.1`, `localhost`, or private user/scan/complaint data in metadata.

### 404, Crawlability, HTTPS, and Manual Domain Steps
- **Custom 404:** `Frontend/404.html` (`noindex`) is served with HTTP `404` by Vercel static hosting (`outputDirectory: "Frontend"`, `framework: null`, no catch-all rewrite) and by Flask for non-`/api/` unknown paths, while `/` and hash routes (`/#file`, `/#url`, `/#qr`, `/#apk`, `/#support`) keep returning HTTP `200` and `/api/*` unknown routes continue returning JSON `404`.
- **Why `robots.txt` and `sitemap.xml` are skipped now:** No real public production domain is configured, and NexGuard is a hash-routed single-page app (`/` only). Never put `127.0.0.1`, guessed domains, `#` fragment routes, or private `/#history`, `/#account`, or complaint tracking URLs in a sitemap.
- **Once you configure a real domain and DNS:**
  1. Point your domain DNS (`A` / `CNAME`) to Vercel (which provisions HTTPS/TLS certificates automatically; do not write a custom TLS server).
  2. Local development at `http://127.0.0.1:8000` uses plain HTTP; any public production backend API must use `https://` (`app.js` blocks non-loopback `http://` API origins when loaded over `https:`) with `SESSION_COOKIE_SECURE=true` and `NEXGUARD_TRUST_PROXY` configured behind TLS termination.
  3. Add `Frontend/robots.txt` allowing `/` and disallowing `/api/` (and any future non-public paths), and add `sitemap.xml` only if you introduce real non-hash public HTML pages on that verified production origin.

### Analytics, Search Console & Privacy Prerequisites (Skipped Until Production Domain)
- **Current status:** Neither Google Analytics nor Google Search Console is installed. This is intentional: NexGuard currently has no verified production domain, collects sensitive security complaints/URLs, and should not run visitor tracking without explicit justification and user consent.
- **Google Search Console (separate from Analytics):** Wait until your real production domain is live over HTTPS, then verify ownership using DNS TXT record (recommended) or the verified-domain HTML meta tag (`google-site-verification`) / HTML file in `Frontend/`. Never use `127.0.0.1` or preview domains for verification, and do not describe Search Console as synced with Analytics unless a real Search Console <-> GA4 link is configured later.
- **Google Analytics (optional, disabled by default):** Do not add Analytics unless visitor metrics answer a clear product question. If added later on a public deployment:
  1. Keep tracking disabled until opt-in consent is granted (and disclose it in the `#privacy` notice).
  2. Never embed service-account JSON or private API credentials in `Frontend/` or `/config.js`.
  3. Never include complaint text, tracking references/tokens, OTPs, passwords, email addresses, full submitted URLs, or uploaded filenames/contents in analytics events, URLs, or page titles.
- **Privacy Policy owner review (`#privacy`):** Before public launch, review jurisdiction-specific requirements (e.g., DPDP Act, GDPR, CCPA/CPRA), set a real operator name and privacy contact email, verify hosting/proxy access-log retention, and verify that self-service account deletion removes data from the actual production database and backups.
