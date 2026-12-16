# NexGuard $0 Vercel Deployment Evaluation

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
- **Request & response body size:** Capped at **4.5 MB** for Vercel Functions (the 20 MiB beta via `VERCEL_SUPPORT_LARGE_REQUEST_BODY=1` requires 4 GB Performance memory, which is not user-configurable on Hobby). NexGuard's local upload scanner supports up to **700 MB** (`MAX_MB = 700`).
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
  - Crucially, **ClamAV** (`clamd` daemon on TCP `127.0.0.1:3310` or `clamscan.exe` plus malware signature databases) is a host-level binary/daemon outside `pip` and is **not available** inside Vercel Python Functions.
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

---

## 2. Implemented Architecture & Capability Flags

Because Vercel Hobby cannot run ClamAV, cannot accept 700 MB uploads (4.5 MB cap), and does not provide durable local SQLite persistence, NexGuard deploys to Vercel **strictly as a static frontend (`static_demo`)** via `NexGuard/vercel.json` (`outputDirectory: "Frontend"`) and `NexGuard/.vercelignore` (excluding `Backend/`).

### Capability Matrix
| Capability Flag | Static Vercel Demo (`static_demo`) | Local Desktop Backend (`local_backend`) | Separate Hosted Backend (optional future) |
|---|---|---|---|
| `fileScan` / `apkScan` | `false` (disabled; local guidance shown) | `true` (up to `700` MB) | `false` if `NEXGUARD_DISABLE_BINARY_UPLOADS=1` (server returns `403 BINARY_UPLOADS_DISABLED`) |
| `urlScan` / `qrScan` | `false` (no live API) | `true` | `true` (`qrImageUpload` disabled if uploads disabled) |
| `complaintsLocalDraft` | `true` (browser-only preview + `.txt` download) | `true` | `true` |
| `complaintsSubmit` / `accounts` / `support` / `feedback` | `false` (disabled; no durable DB) | `true` (SQLite) | `false` when `NEXGUARD_PERSISTENCE_MODE=none` or `NEXGUARD_DISABLE_COMPLAINTS_STORAGE=1` (server returns `503 PERSISTENCE_UNAVAILABLE`) |

### Data Flow & Security Boundaries
- **Static Vercel deployment:** All static assets are served from `Frontend/` with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/config.js`. No user files, URLs, accounts, or complaint reports leave the browser. Only loopback `?api=` overrides (`localhost`, `127.0.0.1`, `::1`) or same-origin URLs are accepted by `app.js` to prevent open-API-redirect phishing.
- **Local desktop backend (`http://127.0.0.1:8000`):** Serves `/config.js` and `/api/health` with live `capabilities`, enforces server-side caps, stores hashed tracking tokens and SQLite data locally, and runs ClamAV/YARA/Androguard locally.

### Server Environment Variables (Values Never Committed)
- `SECRET_KEY`: Long random session signing secret.
- `SESSION_COOKIE_SECURE`: Set `true` behind HTTPS/TLS termination; keep unset for local HTTP.
- `ALLOWED_ORIGIN`: Exact `https://...` or `http://...` frontend origin when serving frontend separately (wildcard `*` is ignored).
- `NEXGUARD_ADMIN_TOKEN`: Minimum 16-char random secret for `/api/admin/*` routes.
- `NEXGUARD_DEPLOYMENT_MODE`, `NEXGUARD_MAX_UPLOAD_MB`, `NEXGUARD_DISABLE_BINARY_UPLOADS`, `NEXGUARD_PERSISTENCE_MODE`, `NEXGUARD_DISABLE_COMPLAINTS_STORAGE`: Optional server capability overrides.
- `NEXGUARD_COMPLAINT_RETENTION_DAYS`: Complaint retention period in days (`1`–`365`, default `90`).
- `GSB_API_KEY`, `PHISHTANK_API_KEY`, `PHISHTANK_USER_AGENT`, `ABUSECH_AUTH_KEY`: Optional external threat-lookup credentials (non-commercial restriction applies to GSB and OpenPhish community feed).
