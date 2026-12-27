"""
=====================================================================
 PROJECT  : NexGuard - Security Analysis Workspace
 TYPE     : Academic mini project (web application prototype)
 TEAM     : TODO (add team names)    GUIDE : TODO (add guide name)
=====================================================================

PROBLEM
  People often download files, open links and install Android apps (APK)
  without knowing whether they are safe. Many tools show only a bare
  "safe / unsafe" label and never explain why.

OBJECTIVE
  NexGuard lets a user submit a FILE, a LINK (URL) or an ANDROID APK and
  returns a simple, honest report: what was checked, what was found, how
  risky it is (LOW / MEDIUM / HIGH / CRITICAL) and what to do next.
  Nothing submitted is ever opened, run or installed.

HOW IT WORKS
  1. Frontend (HTML, CSS, JavaScript) : File, URL, QR, and APK forms,
     coverage & why-breakdown cards, scan history, complaint drafts, help chat.
  2. Backend (Python, Flask)          : receives the item, enforces type/size
     limits, hashes (SHA-256), and stores results/complaints in SQLite.
  3. Detection engines
       - File checks: magic-byte mismatch, double extension, ZIP/macro checks.
       - YARA       : custom pattern rules for suspicious content.
       - Androguard : reads APK metadata, cert fingerprint, and permissions.
       - URL/QR checks: link-shape warnings plus local blocklist (OpenPhish,
         Phishing.Database, URLhaus) and opt-in GSB, PhishTank, and RDAP.
  4. Risk engine : combines findings into a 0-100 score and LOW-CRITICAL
     level, or UNDETERMINED when no engine/feed confirms and no warnings exist.

KEY FEATURES
  - File, URL, QR, and APK scanners with per-engine coverage transparency
  - SHA-256 duplicate caching and private account scan history (90-day TTL)
  - Honest results: "Could not confirm" when no engine/feed gives an answer
  - Text-only scam complaint intake with private token tracking & editable draft
  - Self-tests (test_backend.py, test_improvements.py)

TECHNOLOGIES
  Python 3.12, Flask, Waitress, SQLite, YARA (yara-python),
  Androguard, OpenCV, Pillow, HTML / CSS / JavaScript.

LIMITATIONS
  No scan can prove that something is 100% safe; a result shows only what
  completed checks found. Detection depends on the configured YARA rules,
  optional reputation checks, and threat lists. Academic prototype, not a full antivirus.

FUTURE SCOPE
  Isolated container worker + object storage for public file scanning,
  isolated analysis workers and durable cloud Postgres.

RUN :  python main.py   ->  http://127.0.0.1:8000   (health: /api/health)
=====================================================================
"""
import hashlib, hmac, ipaddress, json, os, re, secrets, smtplib, threading, time, traceback, uuid
import socket
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlparse, unquote
from urllib.request import Request as UrlRequest, urlopen
from urllib.error import HTTPError, URLError

BASE = os.path.dirname(os.path.abspath(__file__))
def load_env_file():
    path = os.path.join(BASE, ".env")
    try:
        with open(path, encoding="utf-8") as env_file:
            for line in env_file:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line: continue
                key, value = line.split("=", 1); key = key.strip(); value = value.strip()
                if key and key not in os.environ: os.environ[key] = value.strip("\"'")
    except OSError: pass
load_env_file()


from flask import Flask, Response, jsonify, request, send_from_directory, session
from werkzeug.exceptions import HTTPException
from werkzeug.datastructures import FileStorage
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from flask.sessions import SecureCookieSessionInterface
if __package__:
    from .analyzers.providers import metadefender, reputation, result as provider_result
    from . import db
    from .risk_engine import build_why_breakdown, compute_risk
    from .analyzers import apk_analyzer, file_analyzer, file_hash_reputation, qr_analyzer, url_analyzer, yara_scan, static_formats
    from .analyzers.file_analyzer import analyze_file, get_sha256
    from .analyzers.url_analyzer import analyze_url
else:
    from analyzers.providers import metadefender, reputation, result as provider_result
    import db
    from risk_engine import build_why_breakdown, compute_risk
    from analyzers import apk_analyzer, file_analyzer, file_hash_reputation, qr_analyzer, url_analyzer, yara_scan, static_formats
    from analyzers.file_analyzer import analyze_file, get_sha256
    from analyzers.url_analyzer import analyze_url

def smtp_settings():
    """Gmail SMTP settings. SMTP_APP is a Google App Password, never the normal Gmail password."""
    user = os.environ.get("SMTP_USER", "").strip()
    app_password = "".join(os.environ.get("SMTP_APP", "").split())
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError:
        port = 587
    if port <= 0 or port > 65535:
        port = 587
    from_name = os.environ.get("MAIL_FROM_NAME", "NexGuard").replace("\r", " ").replace("\n", " ").strip() or "NexGuard"
    notify_to = os.environ.get("SMTP_NOTIFY_TO", "nexguardworkspace@gmail.com").strip()
    if "\r" in notify_to or "\n" in notify_to or not re.fullmatch(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", notify_to):
        notify_to = "nexguardworkspace@gmail.com"
    return {"user": user, "app_password": app_password, "port": port, "from_name": from_name,
            "notify_to": notify_to}

def email_provider_settings():
    provider = os.environ.get("EMAIL_PROVIDER", "" if HOSTED_RUNTIME else "smtp").strip().lower()
    if provider not in ("smtp", "brevo", "resend"):
        provider = ""
    sender = os.environ.get("EMAIL_FROM_ADDRESS", "").strip()
    smtp = smtp_settings()
    if provider == "smtp":
        sender = sender or smtp["user"]
        configured = bool(smtp["user"] and smtp["app_password"])
    elif provider == "brevo":
        configured = bool(os.environ.get("BREVO_API_KEY", "").strip() and sender)
    elif provider == "resend":
        configured = bool(os.environ.get("RESEND_API_KEY", "").strip() and sender)
    else:
        configured = False
    return {"provider": provider, "sender": sender, "configured": configured}

def mail_status():
    settings = smtp_settings()
    selected = email_provider_settings()
    sender = selected["sender"]
    user = sender
    masked = (user[:1] + "***@" + user.split("@", 1)[1]) if "@" in user else None
    return {"configured": selected["configured"], "provider": selected["provider"], "user": masked,
            "port": settings["port"], "from_name": settings["from_name"],
            "dev_otp_enabled": os.environ.get("MAIL_DEV_OTP", "") == "1"}
HOSTED_RUNTIME = os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes", "on")
TMP_DIR = os.path.join(os.environ.get("TMPDIR", "/tmp"), "nexguard-uploads") if HOSTED_RUNTIME else os.path.join(BASE, "uploads_tmp")
os.makedirs(TMP_DIR, exist_ok=True)
if not HOSTED_RUNTIME:
    for _tmp_entry in os.scandir(TMP_DIR):
        if _tmp_entry.is_file():
            try:
                os.remove(_tmp_entry.path)
            except OSError:
                pass
DEFAULT_MAX_UPLOAD_MB = 4 if HOSTED_RUNTIME else 20
MAX_UPLOAD_CEILING_MB = 4 if HOSTED_RUNTIME else 20
QR_MAX_UPLOAD_MB = 5
UPLOAD_UNIT_BYTES = 1_000_000 if HOSTED_RUNTIME else 1024 * 1024
MULTIPART_OVERHEAD_BYTES = 256_000 if HOSTED_RUNTIME else 1024 * 1024


def _configured_max_upload_mb():
    raw = os.environ.get("NEXGUARD_MAX_UPLOAD_MB", str(DEFAULT_MAX_UPLOAD_MB)).strip()
    try:
        parsed = int(raw)
    except ValueError:
        return DEFAULT_MAX_UPLOAD_MB
    return max(0, min(parsed, MAX_UPLOAD_CEILING_MB))


def max_request_body_bytes(limit_mb=None):
    mb = MAX_MB if limit_mb is None else max(0, min(int(limit_mb), MAX_UPLOAD_CEILING_MB))
    if HOSTED_RUNTIME:
        if HOSTED_DISABLE_UPLOADS or mb <= 0:
            return 512_000
        # Vercel limits the full function payload to 4.5 MB. The 4 MB file
        # allowance is decimal bytes, with bounded multipart overhead below it.
        return 4_000_000  # full request body, including any multipart overhead
    if HOSTED_DISABLE_UPLOADS or mb <= 0:
        return 16 * 1024 * 1024
    return max(16 * 1024 * 1024, mb * 1024 * 1024 + MULTIPART_OVERHEAD_BYTES)


def hosted_file_upload_limit_message(limit_mb=None):
    limit = MAX_MB if limit_mb is None else max(0, min(int(limit_mb), MAX_UPLOAD_CEILING_MB))
    return f"This deployment supports files up to {limit} MB. Run NexGuard locally for larger files."


MAX_MB = _configured_max_upload_mb()
# Hosted scans require a configured external scanner and separate file-sharing consent.
HOSTED_DISABLE_UPLOADS = (HOSTED_RUNTIME and not metadefender.configured()) or os.environ.get("NEXGUARD_DISABLE_BINARY_UPLOADS", "").strip().lower() in ("1", "true", "yes", "on")
PERSISTENCE_MODE = os.environ.get("NEXGUARD_PERSISTENCE_MODE", "postgres" if db.USE_POSTGRES else "none" if HOSTED_RUNTIME else "sqlite_local").strip().lower() or "sqlite_local"
DISABLE_COMPLAINTS_STORAGE = os.environ.get("NEXGUARD_DISABLE_COMPLAINTS_STORAGE", "").strip().lower() in ("1", "true", "yes", "on") or PERSISTENCE_MODE == "none"
DEPLOYMENT_MODE = os.environ.get("NEXGUARD_DEPLOYMENT_MODE", "vercel_hosted" if HOSTED_RUNTIME else "local_backend").strip() or "local_backend"
ALLOWED_EXT = set("pdf doc docx xls xlsx ppt pptx txt csv rtf jpg jpeg png gif webp bmp zip rar 7z tar gz iso jar exe msi dll apk mp3 mp4 "
                  "html js py json xml bat cmd scr vbs ps1 docm xlsm pptm".split())

WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Frontend")
app = Flask(__name__, static_folder=WEB_DIR, static_url_path="")
_secret_from_env = os.environ.get("SECRET_KEY", "").strip()
_samesite_raw = os.environ.get("SESSION_COOKIE_SAMESITE", "Lax").strip().capitalize()
if _samesite_raw not in ("Lax", "Strict", "None"):
    _samesite_raw = "Lax"
_secure_cookie = os.environ.get("SESSION_COOKIE_SECURE", "false").strip().lower() in ("1", "true", "yes", "on") or _samesite_raw == "None"
app.config.update(
    SECRET_KEY=_secret_from_env or os.urandom(32),
    PERMANENT_SESSION_LIFETIME=7 * 24 * 60 * 60,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE=_samesite_raw,
    SESSION_COOKIE_NAME="nexguard_session",
    SESSION_COOKIE_SECURE=bool(_secure_cookie or HOSTED_RUNTIME),
)
_trust_proxy_hops = max(0, min(int(os.environ.get("NEXGUARD_TRUST_PROXY", "0") or 0), 4))
if _trust_proxy_hops > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_trust_proxy_hops, x_proto=_trust_proxy_hops, x_host=_trust_proxy_hops)

class RequestAwareSessionInterface(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        # HTTPS is detected directly; set SESSION_COOKIE_SECURE=true behind a TLS-terminating proxy.
        return bool(super().get_cookie_secure(app) or request.is_secure)

app.session_interface = RequestAwareSessionInterface()
app.config["MAX_CONTENT_LENGTH"] = max_request_body_bytes()  # includes bounded multipart overhead (HTTP 413)
scan_lock = threading.Lock()                                  # only ONE file/APK scan at a time
RATE_WINDOW_SECONDS = 60
SCAN_LIMIT_PER_MINUTE = 30
AUTH_LIMIT_PER_MINUTE = 5
COMPLAINT_RETENTION_DAYS = max(1, min(int(os.environ.get("NEXGUARD_COMPLAINT_RETENTION_DAYS", "90")), 365))
FEEDBACK_RETENTION_DAYS = max(1, min(int(os.environ.get("NEXGUARD_FEEDBACK_RETENTION_DAYS", "90")), 365))
_non_local_or_prod = (
    DEPLOYMENT_MODE != "local_backend"
    or os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes", "on")
    or any(os.environ.get(name, "").strip().lower() == "production" for name in ("NODE_ENV", "FLASK_ENV"))
)
DEBUG_ENABLED = (
    not _non_local_or_prod
    and os.environ.get("DEBUG", "").strip().lower() in ("1", "true", "yes", "on")
)
MAIL_STATUS = mail_status()


def production_configuration_errors(environ=None):
    """Return names of required production settings that are absent or unsafe."""
    env = os.environ if environ is None else environ
    mode = str(env.get("NEXGUARD_DEPLOYMENT_MODE", "local_backend")).strip().lower()
    prod_flag = lambda value: str(value or "").strip().lower() in ("1", "true", "yes", "on")
    is_production = (
        mode in ("prod", "production")
        or prod_flag(env.get("VERCEL"))
        or any(str(env.get(name, "")).strip().lower() == "production" for name in ("NODE_ENV", "FLASK_ENV"))
    )
    if not is_production:
        return []

    missing = []
    if len(str(env.get("SECRET_KEY", "")).strip()) < 32:
        missing.append("SECRET_KEY (at least 32 characters)")
    same_site = str(env.get("SESSION_COOKIE_SAMESITE", "Lax")).strip().lower()
    if not prod_flag(env.get("SESSION_COOKIE_SECURE")) and same_site != "none" and not prod_flag(env.get("VERCEL")):
        missing.append("SESSION_COOKIE_SECURE=true")
    if prod_flag(env.get("DEBUG")) or prod_flag(env.get("FLASK_DEBUG")):
        missing.append("DEBUG=false (development server disabled)")

    is_vercel = prod_flag(env.get("VERCEL"))
    persistence_mode = str(env.get("NEXGUARD_PERSISTENCE_MODE", "postgres" if is_vercel else "sqlite_local")).strip().lower()
    persistence_enabled = persistence_mode != "none"
    complaints_enabled = persistence_enabled and not prod_flag(env.get("NEXGUARD_DISABLE_COMPLAINTS_STORAGE"))
    admin_token = str(env.get("NEXGUARD_ADMIN_TOKEN", "")).strip()
    if complaints_enabled and len(admin_token) < 32:
        missing.append("NEXGUARD_ADMIN_TOKEN (at least 32 characters)")

    provider = str(env.get("EMAIL_PROVIDER", "" if is_vercel else "smtp")).strip().lower()
    if persistence_enabled and is_vercel and provider == "smtp":
        missing.append("EMAIL_PROVIDER=brevo or resend (Gmail SMTP is local-only)")
    elif persistence_enabled and provider == "smtp" and not (str(env.get("SMTP_USER", "")).strip() and str(env.get("SMTP_APP", "")).strip()):
        missing.append("SMTP_USER/SMTP_APP (local SMTP delivery)")
    return missing


PRODUCTION_CONFIG_ERRORS = production_configuration_errors()
if PRODUCTION_CONFIG_ERRORS:
    raise RuntimeError("Production startup refused; configure: " + ", ".join(PRODUCTION_CONFIG_ERRORS))


def dev_otp_exposure_allowed(remote_addr=None):
    """Allow returning reset codes only after explicit opt-in from a loopback client."""
    deployment_mode = os.environ.get("NEXGUARD_DEPLOYMENT_MODE", "local_backend").strip().lower()
    if os.environ.get("MAIL_DEV_OTP", "").strip() != "1" or deployment_mode != "local_backend":
        return False
    if os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    if any(os.environ.get(name, "").strip().lower() == "production"
           for name in ("NODE_ENV", "FLASK_ENV")):
        return False
    try:
        return bool(remote_addr and ipaddress.ip_address(remote_addr).is_loopback)
    except ValueError:
        return False

if not _secret_from_env:
    app.logger.warning("SECRET_KEY is not set; using an ephemeral key (sessions reset on restart).")
if dev_otp_exposure_allowed("127.0.0.1"):
    app.logger.warning("Development OTP exposure is enabled by explicit local-only opt-in; never use this configuration publicly.")
app.logger.warning("Mail: OFF — no configured email provider; OTP delivery is unavailable." if not MAIL_STATUS["configured"] else f"Mail: READY ({MAIL_STATUS['provider']} from {MAIL_STATUS['user']})")
if not HOSTED_RUNTIME or db.USE_POSTGRES:
    db.init_db()
    db.cleanup_pending_registrations()
    db.cleanup_account_delete_otps()
    db.delete_rows_older_than(days=90)
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    db.delete_support_older_than(days=COMPLAINT_RETENTION_DAYS)
    db.delete_feedback_older_than(days=FEEDBACK_RETENTION_DAYS)

# ---------- website: the same server shows the NexGuard pages (open http://127.0.0.1:8000) ----------
@app.get("/")
def home():
    return send_from_directory(WEB_DIR, "index.html")

def backend_capabilities():
    persistence_ready = db.USE_POSTGRES or not HOSTED_RUNTIME
    uploads_enabled = persistence_ready and not HOSTED_DISABLE_UPLOADS and MAX_MB > 0 and (not HOSTED_RUNTIME or metadefender.configured())
    complaints_enabled = persistence_ready and not DISABLE_COMPLAINTS_STORAGE
    url_src = url_analyzer.sources()
    return {
        "capabilitiesConfirmed": True,
        "mode": DEPLOYMENT_MODE,
        "apiConfigured": True,
        "fileScan": uploads_enabled,
        "apkScan": uploads_enabled,
        "urlScan": True,
        "qrScan": True,
        "externalLookupAvailable": persistence_ready,
        "qrImageUpload": not HOSTED_RUNTIME and not HOSTED_DISABLE_UPLOADS,
        "accounts": complaints_enabled,
        "complaintsSubmit": complaints_enabled,
        "complaintsLocalDraft": True,
        "support": complaints_enabled,
        "feedback": complaints_enabled,
        "maxUploadMb": MAX_MB if uploads_enabled else 0,
        "maxUploadCeilingMb": MAX_UPLOAD_CEILING_MB,
        "qrMaxUploadMb": 0 if HOSTED_RUNTIME or HOSTED_DISABLE_UPLOADS else QR_MAX_UPLOAD_MB,
        "persistence": "postgres" if db.USE_POSTGRES else "none" if HOSTED_RUNTIME else ("none" if DISABLE_COMPLAINTS_STORAGE else PERSISTENCE_MODE),
        "hostedRuntime": HOSTED_RUNTIME,
        "externalProviders": {
            "reputation": reputation.configuration(),
            "metadefender": {"configured": metadefender.configured(), "fileSharingRequired": True},
            "fileHashReputation": {
                "circlHashlookup": True,
                "malwareBazaar": bool(file_hash_reputation.malwarebazaar_key()),
                "dataSent": "sha256_only",
                "description": "Optional file/APK hash lookups send only SHA-256 after explicit consent; file bytes are not sent.",
            },
            "safeBrowsing": {
                "configured": bool(url_src["safe_browsing"]),
                "description": "Google Safe Browsing URL reputation lookup (opt-in only).",
            },
            "phishtank": {
                "configured": bool(url_src["phishtank"]),
                "description": "PhishTank phishing URL reputation lookup (opt-in only).",
            },
            "rdap": {
                "configured": True,
                "description": "RDAP domain registration age lookup (opt-in only).",
            },
            "localBlocklist": {
                "configured": bool(url_src["blocklist"]),
                "count": url_src["blocklist_count"],
                "ageDays": url_src["blocklist_age_days"],
            },
        },
    }


@app.get("/config.js")
def config_js():                                           # tells the page to talk to THIS server
    caps_json = json.dumps(backend_capabilities())
    resp = Response(
        f"window.NEXGUARD_API = location.origin;\nwindow.NEXGUARD_CAPABILITIES = {caps_json};",
        mimetype="application/javascript",
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp

# ---------- CORS: cross-origin use is opt-in; same-origin app requests need no CORS headers ----------
def parse_allowed_origin(raw):
    text = str(raw or "").strip().rstrip("/")
    if not text or "*" in text or any(ch.isspace() for ch in text):
        return ""
    try:
        parsed = urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    if parsed.username or parsed.password or parsed.path or parsed.params or parsed.query or parsed.fragment:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


ALLOWED_ORIGIN = parse_allowed_origin(os.environ.get("ALLOWED_ORIGIN", ""))


@app.after_request
def add_cors(resp):
    origin = request.headers.get("Origin", "")
    normalized_origin = parse_allowed_origin(origin)
    allowed_norm = parse_allowed_origin(ALLOWED_ORIGIN)
    if normalized_origin and allowed_norm and normalized_origin == allowed_norm:
        resp.headers["Access-Control-Allow-Origin"] = allowed_norm
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Token"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
        resp.headers.add("Vary", "Origin")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=(self)")
    if resp.mimetype == "text/html":
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

# ---------- errors always come back as JSON ----------
def new_diagnostics_id():
    return "NGD-" + uuid.uuid4().hex[:10].upper()


def err(message, code, error_code=None, next_action=None, diagnostics_id=None, extra=None):
    diag_id = diagnostics_id or new_diagnostics_id()
    err_code = error_code or f"HTTP_{code}"
    app.logger.warning("[%s] [%s] HTTP %s: %s", diag_id, err_code, code, message)
    payload = {
        "error": message,
        "error_code": err_code,
        "diagnostics_id": diag_id,
    }
    if next_action:
        payload["next_action"] = next_action
    if isinstance(extra, dict):
        payload.update(extra)
    return jsonify(payload), code

def clear_rate_limits():
    db.clear_rate_limits()


def rate_limit_exceeded(bucket, rl_key, limit, window_seconds=RATE_WINDOW_SECONDS):
    return db.rate_limit_exceeded(bucket, rl_key, limit, window_seconds=window_seconds)


def _ip_hash():
    raw_ip = request.remote_addr or "unknown"
    return hashlib.sha256(raw_ip.encode("utf-8")).hexdigest()[:8]

@app.before_request
def apply_rate_limits():
    endpoint = request.endpoint
    if (HOSTED_RUNTIME and endpoint in ("scan_file", "scan_apk")
            and request.content_length is not None
            and request.content_length > MAX_MB * UPLOAD_UNIT_BYTES):
        return err(hosted_file_upload_limit_message(), 413, error_code="FILE_TOO_LARGE",
                   next_action=f"Choose a file of {MAX_MB} MB or smaller.")
    # Signed-cookie sessions are client-side; a missing user row revokes every old cookie.
    user_id = session.get("user_id")
    if user_id is not None:
        if HOSTED_RUNTIME and not db.USE_POSTGRES:
            session.clear()
        elif not db.get_user_by_id(user_id):
            session.clear()
    if HOSTED_RUNTIME and not db.USE_POSTGRES:
        if endpoint in ("health", "config_js", "providers_status"):
            return None
        # Stateless local analysis is safe without a database. External lookups
        # are disabled in the pipeline because durable quotas are unavailable.
        if endpoint in ("scan_url", "scan_qr"):
            return None
        return err("The hosted API needs its durable database configured before it can process this request.",
                   503, error_code="PERSISTENCE_UNAVAILABLE",
                   next_action="Configure DATABASE_URL for the Vercel backend service.")
    if endpoint in ("scan_file", "scan_apk", "scan_url", "scan_qr"):
        if rate_limit_exceeded("scan", request.remote_addr or "unknown", SCAN_LIMIT_PER_MINUTE):
            return err("Too many scans. Please try again in a minute.", 429,
                       error_code="RATE_LIMITED",
                       next_action="Wait 60 seconds before starting another scan.")
    elif endpoint in ("register", "resend_registration", "verify_registration", "login", "forgot_password", "verify_reset_code", "reset_password", "request_account_deletion", "confirm_account_deletion"):
        if rate_limit_exceeded("auth", request.remote_addr or "unknown", AUTH_LIMIT_PER_MINUTE):
            return err("Too many account attempts. Please try again in a minute.", 429,
                       error_code="AUTH_RATE_LIMITED",
                       next_action="Wait 60 seconds before trying to sign in again.")
    elif endpoint in ("create_complaint", "track_complaint", "delete_complaint"):
        if rate_limit_exceeded("complaint", request.remote_addr or "unknown", 10):
            return err("Too many complaint requests. Please try again in a minute.", 429,
                       error_code="COMPLAINT_RATE_LIMITED",
                       next_action="Wait 60 seconds before submitting or checking another complaint.")
    elif endpoint == "support":
        if rate_limit_exceeded("support", request.remote_addr or "unknown", 10):
            return err("Too many support requests. Please try again in a minute.", 429,
                       error_code="SUPPORT_RATE_LIMITED",
                       next_action="Wait 60 seconds before sending another support message.")
    elif endpoint == "submit_feedback":
        if rate_limit_exceeded("feedback", request.remote_addr or "unknown", 15):
            return err("Too many feedback submissions. Please try again in a minute.", 429,
                       error_code="FEEDBACK_RATE_LIMITED",
                       next_action="Wait 60 seconds before sending more feedback.")
    elif endpoint in ("admin_list_complaints", "admin_update_complaint", "admin_list_support"):
        if rate_limit_exceeded("complaint_admin", request.remote_addr or "unknown", 60):
            return err("Too many staff requests. Please try again shortly.", 429,
                       error_code="ADMIN_RATE_LIMITED")

@app.errorhandler(HTTPException)
def http_error(e):
    if e.code == 404 and not request.path.startswith("/api/") and os.path.exists(os.path.join(WEB_DIR, "404.html")):
        return send_from_directory(WEB_DIR, "404.html"), 404
    limit_mb = QR_MAX_UPLOAD_MB if request.path == "/api/scan/qr" else MAX_MB
    hosted_file_upload = HOSTED_RUNTIME and request.path in ("/api/scan/file", "/api/scan/apk")
    upload_error = hosted_file_upload_limit_message() if hosted_file_upload else f"This file is too large. The limit is {limit_mb} MB."
    msg = {400: "Invalid request.", 413: upload_error, 429: "Too many requests. Please try again shortly."}.get(e.code, "Request could not be completed.")
    next_act = f"Choose a file of {limit_mb} MB or smaller." if e.code == 413 else None
    return err(msg, e.code, error_code=f"HTTP_{e.code}", next_action=next_act)

@app.errorhandler(Exception)
def crash(e):
    diag_id = new_diagnostics_id()
    frames = traceback.extract_tb(e.__traceback__) if e.__traceback__ else []
    location = frames[-1] if frames else None
    # Record a safe code location for operators without logging exception text,
    # request bodies, OTPs, passwords, or complaint content.
    app.logger.error("[%s] Unhandled exception (type=%s endpoint=%s location=%s:%s)",
                     diag_id, type(e).__name__, request.endpoint or "unknown",
                     os.path.basename(location.filename) if location else "unknown",
                     location.lineno if location else "unknown")
    return err("Internal server error.", 500, error_code="INTERNAL_SERVER_ERROR",
               next_action="Try again shortly. Share the diagnostics ID with support if this persists.",
               diagnostics_id=diag_id)

# ---------- account routes ----------
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
DUMMY_PASSWORD_HASH = generate_password_hash("not-a-real-user-password")
RESET_MESSAGE = "A password reset code was sent to your registered email address."
RESET_CODE_ERROR = "That code is invalid or expired. Request a new code and try again."

def send_email(recipient, subject, text):
    """Send one plain-text message through the configured local/hosted provider.

    Logs failure type/status only. Never logs credentials, message body, or OTPs.
    """
    settings = smtp_settings()
    provider = email_provider_settings()
    if HOSTED_RUNTIME and provider["provider"] == "smtp":
        app.logger.warning("Mail: Gmail SMTP is disabled in hosted runtime; configure Brevo or Resend.")
        return False
    if not provider["configured"]:
        app.logger.warning("Mail: not configured. Set EMAIL_PROVIDER and its sender credentials.")
        return False
    if not isinstance(recipient, str) or not EMAIL_RE.fullmatch(recipient.strip()) or any(ch in str(subject) for ch in "\r\n"):
        app.logger.warning("Mail: rejected an invalid recipient or subject.")
        return False
    from_label = formataddr((settings["from_name"], provider["sender"]))
    try:
        if provider["provider"] == "brevo":
            payload = {"sender": {"name": settings["from_name"], "email": provider["sender"]},
                       "to": [{"email": recipient.strip()}], "subject": subject, "textContent": str(text)}
            request = UrlRequest("https://api.brevo.com/v3/smtp/email", data=json.dumps(payload).encode("utf-8"),
                                 headers={"api-key": os.environ["BREVO_API_KEY"].strip(),
                                          "Content-Type": "application/json"}, method="POST")
            with urlopen(request, timeout=15) as response:
                if not 200 <= response.status < 300:
                    app.logger.warning("Mail: provider=brevo returned HTTP %s.", response.status)
                    return False
            return True
        if provider["provider"] == "resend":
            payload = {"from": from_label, "to": [recipient.strip()], "subject": subject, "text": str(text)}
            request = UrlRequest("https://api.resend.com/emails", data=json.dumps(payload).encode("utf-8"),
                                 headers={"Authorization": "Bearer " + os.environ["RESEND_API_KEY"].strip(),
                                          "Content-Type": "application/json"}, method="POST")
            with urlopen(request, timeout=15) as response:
                if not 200 <= response.status < 300:
                    app.logger.warning("Mail: provider=resend returned HTTP %s.", response.status)
                    return False
            return True
        if provider["provider"] != "smtp":
            return False
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = from_label
        message["To"] = recipient.strip()
        message.set_content(text)
        with smtplib.SMTP("smtp.gmail.com", settings["port"], timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(settings["user"], settings["app_password"])
            server.send_message(message)
        return True
    except smtplib.SMTPAuthenticationError:
        app.logger.warning("Mail: Gmail rejected the login. Use a 16-character App Password, not the normal Gmail password.")
    except HTTPError as exc:
        app.logger.warning("Mail: provider=%s returned HTTP %s.", provider["provider"], exc.code)
    except (URLError, socket.timeout, TimeoutError, OSError):
        app.logger.warning("Mail: provider=%s connection failed or timed out.", provider["provider"])
    except smtplib.SMTPException:
        app.logger.warning("Mail: SMTP could not send the message. Check Gmail SMTP settings.")
    except Exception as exc:
        app.logger.warning("Mail: unexpected send failure (type=%s).", type(exc).__name__)
    return False

def _send_notification(kind, record_id, subject, body):
    """Send a stored-submission copy and report delivery status to its caller."""
    settings = smtp_settings()
    if not email_provider_settings()["configured"]:
        app.logger.warning("Mail notification failed: type=%s record_id=%s reason=not_configured", kind, record_id)
        return False
    if not send_email(settings["notify_to"], subject, body):
        app.logger.warning("Mail notification failed: type=%s record_id=%s", kind, record_id)
        return False
    return True

def notify_operator(kind, record_id, subject, body):
    return _send_notification(kind, record_id, subject, body)

def password_reset_email(recipient, otp):
    return send_email(
        recipient,
        "Your NexGuard password reset code",
        f"Your NexGuard password reset code is {otp}. It expires in 10 minutes.\n\n"
        "If you did not ask for this code, you can ignore this email.",
    )

@app.post("/api/forgot-password")
def forgot_password():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid account request.")
    if body_err is not None:
        return body_err
    raw_email, ok = _opt_str(data, "email")
    if not ok or "\x00" in raw_email:
        return err("Invalid email address.", 400, error_code="INVALID_AUTH_PAYLOAD")
    email = raw_email.strip().lower()[:254]
    if rate_limit_exceeded("forgot_ip", request.remote_addr or "unknown", 10, window_seconds=3600):
        return err("Too many password reset requests from this network. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    if not EMAIL_RE.fullmatch(email):
        return err("Invalid email address.", 400, error_code="INVALID_AUTH_PAYLOAD")
    user = db.get_user(email)
    if not user:
        return err("This Gmail is not registered with NexGuard. Please register first.", 404,
                   error_code="EMAIL_NOT_REGISTERED")
    if rate_limit_exceeded("reset_send_email", _email_rate_key(email), 3, window_seconds=3600):
        return err("Too many password reset codes requested. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    if not MAIL_STATUS["configured"] and not dev_otp_exposure_allowed(request.remote_addr):
        return err("Password reset is unavailable because outbound email is not configured.", 503,
                   error_code="PASSWORD_RESET_UNAVAILABLE",
                   next_action="Contact the site administrator to configure email delivery.")
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    otp = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="seconds")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    allowed = db.create_password_reset_request(email_key, user["id"], otp_hash, expires_at)
    if not allowed:
        return err("Too many password reset codes requested. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    if MAIL_STATUS["configured"] and not password_reset_email(email, otp):
        db.invalidate_password_resets(email_key)
        return err("The reset email could not be delivered. Try again later.", 503, error_code="EMAIL_DELIVERY_FAILED")
    response = {"message": RESET_MESSAGE, "code_sent": True}
    if dev_otp_exposure_allowed(request.remote_addr) and allowed:
        response["dev_otp"] = otp
    return jsonify(response)

@app.post("/api/verify-reset-code")
def verify_reset_code():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid verification request.")
    if body_err is not None:
        return body_err
    raw_email, ok_email = _opt_str(data, "email")
    otp, ok_otp = _opt_str(data, "otp")
    if not ok_email or not ok_otp or "\x00" in raw_email or "\x00" in otp:
        return err(RESET_CODE_ERROR, 400)
    email = raw_email.lower()[:254]
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"\d{6}", otp):
        return err(RESET_CODE_ERROR, 400)
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    if rate_limit_exceeded("reset_verify_email", email_key, 5, window_seconds=600):
        return err("Too many code attempts for this email. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    if not db.verify_password_reset(email, email_key, otp_hash):
        return err(RESET_CODE_ERROR, 400)
    return jsonify(message="Code verified.")

@app.post("/api/reset-password")
def reset_password():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid password reset request.")
    if body_err is not None:
        return body_err
    raw_email, ok_email = _opt_str(data, "email")
    otp, ok_otp = _opt_str(data, "otp")
    if not ok_email or not ok_otp or "\x00" in raw_email or "\x00" in otp:
        return err(RESET_CODE_ERROR, 400)
    email = raw_email.lower()[:254]
    password = data.get("new_password", "")
    if not isinstance(password, str) or "\x00" in password or len(password) < 8 or len(password) > 256:
        return err("Your new password must be between 8 and 256 characters.", 400)
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"\d{6}", otp):
        return err(RESET_CODE_ERROR, 400)
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    if rate_limit_exceeded("reset_verify_email", email_key, 5, window_seconds=600):
        return err("Too many code attempts for this email. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    if not db.reset_password(email, email_key, otp_hash, generate_password_hash(password)):
        return err(RESET_CODE_ERROR, 400)
    session.clear()
    return jsonify(message="Password updated. Please log in.")

REGISTRATION_MESSAGE = "Verification code sent. Enter it to finish creating your account."
USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,31}$")
RESERVED_USERNAMES = {"admin", "support", "root", "nexguard", "system", "help", "api", "null", "undefined"}

def _email_rate_key(email):
    return hashlib.sha256(email.lower().encode("utf-8")).hexdigest()

def _new_otp():
    code = f"{secrets.randbelow(1_000_000):06d}"
    return code, hashlib.sha256(code.encode("ascii")).hexdigest(), (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="seconds")

def _send_registration_code(email, code):
    return send_email(email, "Your NexGuard registration code",
                      f"Your NexGuard registration code is {code}. It expires in 10 minutes.\n\n"
                      "If you did not request this code, you can ignore this email.")

@app.post("/api/register")
@app.post("/api/auth/register")
def register():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid registration request.")
    if body_err is not None: return body_err
    raw_email, ok_email = _opt_str(data, "email")
    raw_username, ok_username = _opt_str(data, "username")
    password = data.get("password", "")
    email = raw_email.strip().lower()
    username = raw_username.strip().lower() if ok_username else ""
    if (not ok_email or not ok_username or "\x00" in raw_email or "\x00" in raw_username or not USERNAME_RE.fullmatch(raw_username)
            or username in RESERVED_USERNAMES or "@" in raw_username or not isinstance(password, str) or "\x00" in password
            or not EMAIL_RE.fullmatch(email) or len(email) > 254 or len(password) < 8 or len(password) > 256):
        return err("Enter a valid username, email, and password between 8 and 256 characters.", 400)
    email_key = _email_rate_key(email)
    if rate_limit_exceeded("registration_email", email_key, 3, window_seconds=600):
        return err("Too many registration codes requested. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    if db.get_user(email):
        return err("This Gmail is already registered. Please log in or reset your password.", 409,
                   error_code="EMAIL_ALREADY_REGISTERED")
    if db.username_taken(username, for_email=email):
        return err("This username is already taken.", 409, error_code="USERNAME_TAKEN")
    if not MAIL_STATUS["configured"]:
        return err("Email is not configured. Registration code delivery is unavailable.", 503,
                   error_code="EMAIL_NOT_CONFIGURED", next_action="Ask the site operator to configure SMTP_USER and SMTP_APP.")
    code, otp_hash, expires = _new_otp()
    pending_id = db.create_pending_registration(email, username, generate_password_hash(password), otp_hash, expires)
    if not _send_registration_code(email, code):
        db.discard_pending_registration(pending_id)
        return err("We could not deliver the registration email, so no usable code was created. Check the address and try again later.",
                   503, error_code="EMAIL_DELIVERY_FAILED")
    return jsonify(message=REGISTRATION_MESSAGE, code_sent=True)

@app.post("/api/register/resend")
@app.post("/api/auth/register/resend")
def resend_registration():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    if not MAIL_STATUS["configured"]:
        return err("Email is not configured. Registration code delivery is unavailable.", 503, error_code="EMAIL_NOT_CONFIGURED")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid registration request.")
    if body_err is not None: return body_err
    raw_email, ok = _opt_str(data, "email")
    email = raw_email.lower() if ok and "\x00" not in raw_email else ""
    if not EMAIL_RE.fullmatch(email) or len(email) > 254:
        return jsonify(message=REGISTRATION_MESSAGE)
    email_key = _email_rate_key(email)
    if rate_limit_exceeded("registration_email", email_key, 3, window_seconds=600):
        return err("Too many registration codes requested. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    if db.get_user(email):
        return err("This Gmail is already registered. Please log in or reset your password.", 409,
                   error_code="EMAIL_ALREADY_REGISTERED")
    pending = db.pending_registration(email)
    if not pending or pending["used"]:
        return err("No pending registration was found. Start registration again.", 404, error_code="PENDING_REGISTRATION_NOT_FOUND")
    code, otp_hash, expires = _new_otp()
    pending_id = db.create_pending_registration(email, pending["username"], pending["password_hash"], otp_hash, expires)
    if not _send_registration_code(email, code):
        db.discard_pending_registration(pending_id)
        return err("We could not deliver the registration email, so the previous code is no longer valid. Try again later.",
                   503, error_code="EMAIL_DELIVERY_FAILED")
    return jsonify(message=REGISTRATION_MESSAGE, code_sent=True)

@app.post("/api/register/verify")
@app.post("/api/auth/register/verify")
def verify_registration():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    if not MAIL_STATUS["configured"]:
        return err("Email is not configured. Registration verification is unavailable.", 503, error_code="EMAIL_NOT_CONFIGURED")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid registration verification request.")
    if body_err is not None: return body_err
    raw_email, ok_email = _opt_str(data, "email")
    code, ok_code = _opt_str(data, "otp")
    email = raw_email.lower() if ok_email and "\x00" not in raw_email else ""
    if not ok_email or not ok_code or not EMAIL_RE.fullmatch(email) or len(email) > 254 or not re.fullmatch(r"\d{6}", code):
        return err("That code is invalid or expired. Request a new code and try again.", 400, error_code="INVALID_REGISTRATION_CODE")
    if rate_limit_exceeded("registration_check", _email_rate_key(email), 5, window_seconds=600):
        return err("Too many code attempts for this email. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(code.encode("ascii")).hexdigest()
    if not db.verify_pending_registration(email, otp_hash):
        return err("That code is invalid or expired. Request a new code and try again.", 400, error_code="INVALID_REGISTRATION_CODE")
    user = db.get_user(email)
    session.clear(); session.permanent = True; session["user_id"] = user["id"]
    return jsonify(message="Registration verified. You are signed in.", email=email, username=user["username"]), 201

@app.post("/api/account/delete/request")
def request_account_deletion():
    user_id = session.get("user_id")
    user = db.get_user_by_id(user_id) if user_id is not None else None
    if not user: return err("Sign in to request account deletion.", 401, error_code="AUTH_REQUIRED")
    if not MAIL_STATUS["configured"]:
        return err("Email is not configured. Account deletion verification is unavailable.", 503, error_code="EMAIL_NOT_CONFIGURED")
    email_key = _email_rate_key(user["email"])
    if rate_limit_exceeded("account_delete_send", email_key, 3, window_seconds=600):
        return err("Too many deletion codes requested. Try again later.", 429, error_code="AUTH_RATE_LIMITED")
    code, otp_hash, expires = _new_otp()
    challenge_id = db.create_account_delete_otp(user_id, otp_hash, expires)
    sent = send_email(user["email"], "Confirm deleting your NexGuard account",
                      f"Your NexGuard account deletion code is {code}. It expires in 10 minutes.\n\n"
                      "If you did not request deletion, ignore this email. Your account will remain unchanged.")
    if not sent:
        db.discard_account_delete_otp(challenge_id)
        return err("Email could not be sent. Your account was not deleted; try again later.", 503, error_code="EMAIL_DELIVERY_FAILED")
    return jsonify(message="A deletion code was sent to the email address on your account.")

@app.post("/api/account/delete/confirm")
def confirm_account_deletion():
    user_id = session.get("user_id")
    if user_id is None or not db.get_user_by_id(user_id):
        session.clear()
        return err("Sign in to request account deletion.", 401, error_code="AUTH_REQUIRED")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid account deletion request.")
    if body_err is not None: return body_err
    code, ok = _opt_str(data, "otp")
    if not ok or not re.fullmatch(r"\d{6}", code):
        return err("That code is invalid or expired. Request a new code and try again.", 400, error_code="INVALID_DELETE_CODE")
    user = db.get_user_by_id(user_id)
    if rate_limit_exceeded("account_delete_check", _email_rate_key(user["email"]), 5, window_seconds=600):
        return err("Too many code attempts. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(code.encode("ascii")).hexdigest()
    if not db.delete_account_with_otp(user_id, otp_hash):
        return err("That code is invalid or expired. Request a new code and try again.", 400, error_code="INVALID_DELETE_CODE")
    session.clear()
    return jsonify(message="Your account and account-linked data were deleted.")

@app.post("/api/login")
@app.post("/api/auth/login")
def login():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "AUTH_TOO_LARGE", "INVALID_AUTH_PAYLOAD", "Invalid login request.")
    if body_err is not None:
        return body_err
    raw_identifier, ok_identifier = _opt_str(data, "identifier" if "identifier" in data else "email")
    password = data.get("password", "")
    identifier = raw_identifier.strip().lower()[:254] if ok_identifier and "\x00" not in raw_identifier else ""
    is_email = "@" in identifier
    login_key = ("email:" if is_email else "username:") + identifier if identifier else ""
    email_key = hashlib.sha256(login_key.encode("utf-8")).hexdigest() if login_key else ""
    if email_key and db.rate_limit_is_blocked("login_email_fail", email_key, 10, window_seconds=600):
        return err("Too many failed login attempts for this account. Please try again later.", 429,
                   error_code="AUTH_RATE_LIMITED")
    bounded_pw = isinstance(password, str) and "\x00" not in password and len(password) <= 256
    user = (db.get_user(identifier) if is_email else db.get_user_by_username(identifier)) if bounded_pw and identifier else None
    password_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    valid = bounded_pw and check_password_hash(password_hash, password)
    if not user or not valid:
        if email_key:
            db.record_rate_limit_hit("login_email_fail", email_key, window_seconds=600)
        return err("Wrong email/username or password", 401)
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    return jsonify(message="Login successful.", email=user["email"], username=user["username"])

@app.post("/api/support")
def support():
    user_id = session.get("user_id")
    if not user_id:
        return err(
            "Please log in or create an account to send a support request.",
            401,
            error_code="AUTH_REQUIRED",
            next_action="Sign in first, then send your message.",
        )
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Support message persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(16 * 1024, "SUPPORT_TOO_LARGE", "INVALID_SUPPORT", "Invalid support request.")
    if body_err is not None:
        return body_err
    honeypot, ok = _opt_str(data, "website")
    if not ok or "\x00" in honeypot or len(honeypot) > 120 or honeypot:
        return err("Support request could not be processed.", 400, error_code="INVALID_SUPPORT")
    fields = {}
    for field in ("name", "email", "topic", "message"):
        val, ok = _opt_str(data, field)
        if not ok or "\x00" in val:
            return err("Support fields must be plain text.", 400, error_code="INVALID_SUPPORT")
        fields[field] = val
    name = re.sub(r"[\r\n]+", " ", fields["name"]).strip()
    email = re.sub(r"[\r\n]+", " ", fields["email"]).strip().lower()
    topic = re.sub(r"[\r\n]+", " ", fields["topic"]).strip()
    message = fields["message"]
    if not name or len(name) > 80:
        return err("Enter your name (up to 80 characters).", 400)
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return err("Enter a valid email address.", 400)
    if not topic or len(topic) > 80:
        return err("Choose a valid support topic.", 400)
    if len(message) < 10 or len(message) > 1500:
        return err("Your message must be between 10 and 1500 characters.", 400)
    if _contains_sensitive_secret(name, topic, message):
        return err(
            "Do not enter passwords, PINs, OTPs, CVVs, or card numbers in support messages.",
            400,
            error_code="SUPPORT_SENSITIVE_DATA_BLOCKED",
            next_action="Remove any sensitive credentials before sending your message.",
        )
    scan_id, ok_scan = _opt_str(data, "scan_id")
    if not ok_scan or "\x00" in scan_id or len(scan_id) > 32:
        return err("Choose a valid saved scan or leave it unattached.", 400, error_code="INVALID_SUPPORT_SCAN")
    scan_facts = None
    if scan_id:
        scan_facts = _build_scan_facts(scan_id, user_id)
        if not scan_facts:
            return err("The selected scan is not available in your account.", 404,
                       error_code="SUPPORT_SCAN_NOT_FOUND")
    message_id = db.add_support_message(name, email, topic, message,
                                        scan_facts["scan_id"] if scan_facts else None, scan_facts)
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    scan_note = (f"\nAttached NexGuard scan: {scan_facts['scan_id']}\nTarget type: {scan_facts['target_type']}\n"
                 f"Recorded verdict: {scan_facts['status']}\nRisk level: {scan_facts['risk_level']}\n"
                 "These scan fields are NexGuard records; the message remains user-provided.") if scan_facts else "\nAttached NexGuard scan: None"
    email_sent = notify_operator("support", message_id, "NexGuard support request",
                    f"Support message ID: {message_id}\nTime: {created}\nName: {name}\nUser email: {email}\n"
                    f"Topic: {topic}{scan_note}\n\nMessage:\n{message}")
    response_message = ("Your support request was received and saved; an email copy was sent to the NexGuard team."
                        if email_sent else "Your support request was received and saved, but its email copy could not be sent. Please contact the operator directly if it needs prompt attention.")
    return jsonify(message=response_message, message_id=message_id,
                   email_delivery="sent" if email_sent else "failed",
                   attached_scan=scan_facts), 201


COMPLAINT_GUIDANCE = {
    "fake_website": {
        "label": "Fake or suspicious website / phishing link",
        "evidence_checklist": [
            "Exact suspicious URL, SMS/email text containing the link, and timestamp (without clicking or entering credentials).",
            "Screenshots of the webpage, sender address, or fake login prompt saved locally on your device.",
            "NexGuard scan ID and engine findings if you scanned the link or QR code.",
            "Bank or card block confirmation reference if you interacted with the page (do not share passwords, PINs, or OTPs).",
        ],
        "official_channels": [
            {"name": "National Cybercrime Reporting Portal (India)", "url": "https://cybercrime.gov.in/", "note": "Select 'Report Cyber Crime' -> Financial/Phishing; verify OTP/identity directly on cybercrime.gov.in."},
            {"name": "National Cyber Helpline 1930 / Bank Fraud Desk", "url": "", "note": "If money left an account or card, call your bank and helpline 1930 promptly; outside India use your national CERT or local police portal."},
        ],
    },
    "fake_app": {
        "label": "Fake or harmful app / APK",
        "evidence_checklist": [
            "Where and how the app or .apk file was shared (chat link, fake store page, SMS, or ad).",
            "App name, Android package name, SHA-256 hash, or certificate fingerprint if scanned with NexGuard.",
            "Screenshots of permission prompts, fake branding, or messages urging installation.",
            "Record of device isolation or uninstall steps taken (do not upload APKs to third-party portals unless the official authority asks).",
        ],
        "official_channels": [
            {"name": "National Cybercrime Reporting Portal (India)", "url": "https://cybercrime.gov.in/", "note": "Attach saved screenshots and the APK hash directly on the official portal."},
            {"name": "App Store Abuse Report & Helpline 1930", "url": "", "note": "If payment or banking access was compromised, notify your bank immediately and report via 1930 or your local cyber authority."},
        ],
    },
    "call_or_message": {
        "label": "Fraudulent call, SMS, messaging account, or social profile",
        "evidence_checklist": [
            "Caller phone number(s), SMS sender ID/text, messaging handle, or social profile link.",
            "Exact date, time, and summary of requests made (e.g., KYC update, remote-access app, or urgent transfer).",
            "Call-log and chat screenshots saved locally (crop or redact unrelated personal details).",
            "Any fake links or QR codes sent inside the message.",
        ],
        "official_channels": [
            {"name": "National Cybercrime Reporting Portal (India)", "url": "https://cybercrime.gov.in/", "note": "Report under Suspect / Unsolicited Communication or Social Media Fraud after logging in directly on the portal."},
            {"name": "Chakshu / Sanchar Saathi (Suspected Fraud Comms) & Platform Report", "url": "https://sancharsaathi.gov.in/", "note": "Report suspected fraud calls/SMS to telecom portals (such as Chakshu in India) or in-app abuse reporting; call 1930 if funds were lost."},
        ],
    },
    "payment_fraud": {
        "label": "Payment request or transaction fraud (UPI, card, bank)",
        "evidence_checklist": [
            "Transaction reference / UTR number, exact amount, currency, date, and time from your bank statement.",
            "Recipient UPI ID, merchant name, phone number, or masked destination reference (never include your PIN, OTP, CVV, or full card number).",
            "Screenshots of the payment request, QR code, invoice, or conversation leading to the transfer.",
            "Complaint or dispute ticket number issued by your bank, card issuer, or payment app.",
        ],
        "official_channels": [
            {"name": "National Cyber Helpline 1930 & Cybercrime Portal", "url": "https://cybercrime.gov.in/", "note": "Report financial fraud at cybercrime.gov.in or call 1930 promptly; notify your bank/payment provider dispute desk immediately."},
            {"name": "Bank / Payment App Grievance & Card Chargeback Desk", "url": "", "note": "File an unauthorized or scam transaction dispute using your bank's official app or branch channel."},
        ],
    },
    "impersonation": {
        "label": "Brand, bank, government, or person impersonation",
        "evidence_checklist": [
            "Impersonated organization/person name alongside the fake handle, domain, phone number, or profile URL.",
            "Screenshots of fake ID cards, forged notices, spoofed emails, or cloned social profiles.",
            "NexGuard URL or QR scan findings if a lookalike domain or QR payload was checked.",
            "Timeline of contact and any payment or data requests made by the impersonator.",
        ],
        "official_channels": [
            {"name": "National Cybercrime Reporting Portal (India)", "url": "https://cybercrime.gov.in/", "note": "Submit identity theft or impersonation details directly on the official portal with your saved screenshots."},
            {"name": "Affected Brand / Bank Official Support & Helpline 1930", "url": "", "note": "Alert the impersonated institution through its verified website/number so they can warn customers or issue takedowns."},
        ],
    },
    "other": {
        "label": "Other suspected cyber incident",
        "evidence_checklist": [
            "Chronological timeline with dates, times, accounts, and identifiers involved.",
            "Screenshots, message exports, or NexGuard scan IDs/SHA-256 hashes saved locally.",
            "Any financial reference numbers without entering passwords, PINs, OTPs, CVVs, or full card numbers.",
        ],
        "official_channels": [
            {"name": "National Cybercrime Reporting Portal (India)", "url": "https://cybercrime.gov.in/", "note": "Review and submit directly via your national cybercrime portal or local law enforcement."},
        ],
    },
}


def _build_scan_facts(scan_id, user_id):
    """Build verified NexGuard scan summary from an owned DB scan record (never client-supplied)."""
    if not scan_id or user_id is None:
        return None
    row = db.get_scan(scan_id, user_id)
    if not row:
        return None
    meta = {}
    if "meta_json" in row.keys() and row["meta_json"]:
        try:
            meta = json.loads(row["meta_json"]) or {}
        except ValueError:
            meta = {}
    indicators = []
    try:
        indicators = json.loads(row["indicators_json"] or "[]")
    except ValueError:
        indicators = []
    cov = meta.get("coverage") or {}
    return {
        "scan_id": row["scan_id"],
        "target_type": row["target_type"],
        "target_name": row["target_name"],
        "sha256": row["sha256"],
        "status": row["status"],
        "risk_level": row["risk_level"],
        "scanned_at": row["created_at"],
        "partial_result": bool(meta.get("partial_result")),
        "coverage_summary": f"{cov.get('completed', 0)}/{cov.get('total', 0)} checks completed" if cov else "Recorded",
        "findings": [
            {"severity": i.get("severity", "info"), "title": i.get("title", "Signal noted")}
            for i in indicators[:6]
        ],
    }


def _row_scan_facts(row):
    if "scan_facts_json" in row.keys() and row["scan_facts_json"]:
        try:
            return json.loads(row["scan_facts_json"])
        except ValueError:
            return None
    return None


def complaint_draft(row):
    """Create an editable factual draft separating user claims from NexGuard-checked scan facts."""
    guidance = COMPLAINT_GUIDANCE.get(row["category"], COMPLAINT_GUIDANCE["other"])
    scan_facts = _row_scan_facts(row)
    lines = [
        "CYBER INCIDENT REPORT — USER-EDITABLE DRAFT",
        "Prepared for your review before independent submission. NexGuard does NOT submit complaints, verify user claims, or promise specific outcomes.",
        "",
        "================================================================",
        "SECTION 1: USER-PROVIDED CLAIMS (Not independently verified by NexGuard)",
        "================================================================",
        f"Incident category: {guidance['label']}",
        f"Incident date: {row['incident_date'] or 'Not provided'}",
        f"Suspected website / app / phone / account / payment identifier: {row['suspect_identifier']}",
        f"Reported financial loss (if any): {row['loss_amount'] or 'Not provided'}",
        "",
        "Incident narrative (as stated by complainant):",
        row["description"],
    ]
    if row["evidence_notes"]:
        lines += ["", "Evidence notes listed by complainant (saved locally, not uploaded to NexGuard):", row["evidence_notes"]]

    lines += [
        "",
        "================================================================",
        "SECTION 2: TECHNICAL FACTS CHECKED BY NEXGUARD (Static / Local Lookup Record)",
        "================================================================",
    ]
    if scan_facts:
        lines += [
            f"Linked Scan ID: {scan_facts['scan_id']} ({scan_facts['target_type']})",
            f"Checked target: {scan_facts['target_name']}",
            f"Checked at (UTC): {scan_facts['scanned_at']}",
        ]
        if scan_facts.get("sha256"):
            lines.append(f"File SHA-256: {scan_facts['sha256']}")
        lines.append(f"Recorded NexGuard status: {scan_facts['status']} (Risk level: {scan_facts['risk_level']}; {scan_facts['coverage_summary']})")
        if scan_facts.get("partial_result"):
            lines.append("Partial scan notice: Not all configured checks completed; 'no detection' does not prove safety.")
        if scan_facts.get("findings"):
            lines.append("Observed static/reputation signals:")
            for item in scan_facts["findings"]:
                lines.append(f"  - [{str(item.get('severity', 'info')).upper()}] {item.get('title', '')}")
        else:
            lines.append("Observed static/reputation signals: None recorded in completed checks (note: 'no detection' does not prove safety).")
    else:
        lines += [
            "No NexGuard scan record was linked to this draft.",
            "NexGuard has NOT independently checked the suspected URL, app, caller, account, or transaction details listed in Section 1.",
        ]

    lines += [
        "",
        "================================================================",
        "SECTION 3: EVIDENCE CHECKLIST & SELF-SUBMISSION REMINDERS",
        "================================================================",
        "Prepare these items on your own device before opening the official portal:",
    ]
    for item in guidance["evidence_checklist"]:
        lines.append(f"  [ ] {item}")
    lines += [
        "",
        "Official reporting handoff (user-initiated):",
    ]
    for channel in guidance["official_channels"]:
        url_part = f" ({channel['url']})" if channel.get("url") else ""
        lines.append(f"  - {channel['name']}{url_part}: {channel['note']}")
    lines += [
        "  - Outside India: submit directly via your local police cyber unit or national CERT reporting channel.",
        "  - Review and edit every line above, complete login, identity verification, and any official portal OTP entry directly on the government site, attach your local evidence files there, and keep your portal acknowledgment ID.",
        "  - Reminder: Never enter passwords, card/UPI PINs, OTPs, CVVs, or full card numbers into NexGuard.",
    ]
    return "\n".join(lines)


def public_complaint(row, include_draft=True):
    events = db.complaint_events(row["id"])
    guidance = COMPLAINT_GUIDANCE.get(row["category"], COMPLAINT_GUIDANCE["other"])
    scan_facts = _row_scan_facts(row)
    result = {
        "reference": row["complaint_ref"],
        "category": row["category"],
        "category_label": guidance["label"],
        "status": row["status"],
        "status_note": row["status_note"] or "",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "user_claims": {
            "incident_date": row["incident_date"] or "",
            "suspect_identifier": row["suspect_identifier"],
            "description": row["description"],
            "loss_amount": row["loss_amount"] or "",
            "evidence_notes": row["evidence_notes"] or "",
        },
        "scan_facts": scan_facts,
        "guidance": {
            "evidence_checklist": guidance["evidence_checklist"],
            "official_channels": guidance["official_channels"],
        },
        "timeline": [{"status": e["status"], "note": e["note"], "created_at": e["created_at"]} for e in events],
    }
    if include_draft:
        saved_draft = row["draft_text"] if "draft_text" in row.keys() and row["draft_text"] else ""
        result["draft"] = saved_draft or complaint_draft(row)
    return result


def _luhn_ok(digits):
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


NUMERIC_SECRET_RE = re.compile(
    r"\b(?:otp|one[- ]time[- ]?(?:password|passcode|pin)|(?:atm|upi|card|debit|credit|bank|login)[- ]?pin|mpin)\b\s*(?:is|was|=|:|-|#)?\s*\d{4,10}\b|"
    r"\b(?:cvv2?|cvc2?)\b\s*(?:is|was|=|:|-|#)?\s*\d{3,4}\b",
    re.I,
)
ASSIGNED_SECRET_RE = re.compile(r"\b(pin|passcode|password)\b\s*(is|was|=|:)\s*(\S{4,64})", re.I)
SAFE_SECRET_PROSE_WORDS = frozenset({
    "stolen", "leaked", "compromised", "hacked", "changed", "reset", "blocked",
    "locked", "expired", "required", "requested", "asked", "needed", "entered",
    "shared", "exposed", "unknown", "forgotten", "invalid", "wrong", "correct",
    "sent", "received", "used", "missing", "disabled", "updated", "verified",
    "rejected", "taken", "copied", "captured", "phished", "similar", "different",
    "weak", "strong", "saved", "stored", "visible", "shown", "redacted",
})
POSTAL_PIN_PREFIX_RE = re.compile(r"\b(?:postal|branch|zip|area)\s+$", re.I)
PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _is_redacted_or_safe_secret_match(val, match):
    keyword = match.group(1).lower()
    connector = match.group(2).lower()
    cleaned = match.group(3).strip(".,;:!?\"'()[]{}")
    if not cleaned or cleaned.upper() in ("REDACTED", "REDACTED_CARD"):
        return True
    if re.fullmatch(r"[*xX#_-]{4,}", cleaned):
        return True
    if keyword == "pin" and POSTAL_PIN_PREFIX_RE.search(val[:match.start()]):
        return True
    if connector in ("is", "was") and cleaned.lower() in SAFE_SECRET_PROSE_WORDS:
        return True
    return False


def _contains_sensitive_secret(*fields):
    for val in fields:
        if not isinstance(val, str) or not val:
            continue
        if NUMERIC_SECRET_RE.search(val):
            return True
        for match in ASSIGNED_SECRET_RE.finditer(val):
            if not _is_redacted_or_safe_secret_match(val, match):
                return True
        for match in PAN_CANDIDATE_RE.finditer(val):
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                return True
    return False


def _read_bounded_json(max_bytes, too_large_code, invalid_code, invalid_msg="Invalid request payload."):
    if request.content_length and request.content_length > max_bytes:
        return None, err("Request payload is too large.", 413, error_code=too_large_code)
    raw = request.stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return None, err("Request payload is too large.", 413, error_code=too_large_code)
    if request.mimetype == "multipart/form-data":
        return None, err(invalid_msg, 400, error_code=invalid_code)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, err(invalid_msg, 400, error_code=invalid_code)
    if not isinstance(data, dict):
        return None, err(invalid_msg, 400, error_code=invalid_code)
    return data, None


def _opt_str(data, key):
    val = data.get(key)
    if val is None:
        return "", True
    if not isinstance(val, str):
        return "", False
    return val.strip(), True


@app.post("/api/complaints")
def create_complaint():
    user_id = session.get("user_id")
    if not user_id:
        return err(
            "Please log in or create an account to submit a report.",
            401,
            error_code="AUTH_REQUIRED",
            next_action="Sign in first, then submit your report.",
        )
    if DISABLE_COMPLAINTS_STORAGE:
        return err(
            "Server-side complaint saving is disabled in this environment because no durable database is configured.",
            503,
            error_code="PERSISTENCE_UNAVAILABLE",
            next_action="Use the local draft preview to copy or download your report as a .txt file.",
        )
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    if request.mimetype == "multipart/form-data":
        if request.content_length and request.content_length > 32 * 1024:
            return err("Request payload is too large.", 413, error_code="COMPLAINT_TOO_LARGE")
        raw_probe = request.stream.read(32 * 1024 + 1)
        if len(raw_probe) > 32 * 1024:
            return err("Request payload is too large.", 413, error_code="COMPLAINT_TOO_LARGE")
        return err(
            "Complaint reports are text-only. File attachments are not supported.",
            400,
            error_code="COMPLAINT_ATTACHMENTS_UNSUPPORTED",
        )
    data, body_err = _read_bounded_json(32 * 1024, "COMPLAINT_TOO_LARGE", "INVALID_COMPLAINT", "Invalid complaint details.")
    if body_err is not None:
        return body_err
    if any(data.get(k) not in (None, "", []) for k in ("attachments", "files", "file")):
        return err(
            "Complaint reports are text-only. File attachments are not supported.",
            400,
            error_code="COMPLAINT_ATTACHMENTS_UNSUPPORTED",
        )
    fields = {}
    for field in ("category", "incident_date", "suspect_identifier", "description", "loss_amount", "evidence_notes", "contact_email", "scan_id", "edited_draft"):
        val, ok = _opt_str(data, field)
        if not ok or "\x00" in val:
            return err("Complaint fields must be plain text.", 400, error_code="INVALID_COMPLAINT")
        fields[field] = val
    category = re.sub(r"[\r\n]+", " ", fields["category"]).strip().lower()
    incident_date = re.sub(r"[\r\n]+", " ", fields["incident_date"]).strip()
    suspect_identifier = re.sub(r"[\r\n]+", " ", fields["suspect_identifier"]).strip()
    description = fields["description"]
    loss_amount = re.sub(r"[\r\n]+", " ", fields["loss_amount"]).strip()
    evidence_notes = fields["evidence_notes"]
    contact_email = re.sub(r"[\r\n]+", " ", fields["contact_email"]).strip().lower()
    scan_id = re.sub(r"[\r\n]+", " ", fields["scan_id"]).strip().upper()
    edited_draft = fields["edited_draft"]
    consent = data.get("consent") is True
    if category not in db.COMPLAINT_CATEGORIES:
        return err("Choose a complaint type.", 400, error_code="INVALID_COMPLAINT_CATEGORY")
    if not suspect_identifier or len(suspect_identifier) > 500:
        return err("Enter the suspected URL, app, phone number, handle, or payment identifier (up to 500 characters).", 400,
                   error_code="INVALID_COMPLAINT_IDENTIFIER")
    if len(description) < 20 or len(description) > 5000:
        return err("Describe what happened in 20 to 5000 characters.", 400, error_code="INVALID_COMPLAINT_DESCRIPTION")
    if len(evidence_notes) > 2000 or len(loss_amount) > 80 or len(edited_draft) > 12000:
        return err("Evidence notes, amount, or edited draft are too long.", 400, error_code="INVALID_COMPLAINT_DETAILS")
    if _contains_sensitive_secret(suspect_identifier, description, evidence_notes, loss_amount, contact_email, edited_draft):
        return err(
            "Do not include passwords, PINs, OTPs, CVVs, or payment card numbers in your report. Redact them and try again.",
            400,
            error_code="COMPLAINT_SENSITIVE_DATA_BLOCKED",
            next_action="Use the redaction button or replace any numeric OTP, PIN, password, CVV, or card number with [REDACTED].",
        )
    if incident_date:
        try:
            datetime.strptime(incident_date, "%Y-%m-%d")
        except ValueError:
            return err("Choose a valid incident date.", 400, error_code="INVALID_COMPLAINT_DATE")
    if contact_email and (len(contact_email) > 254 or not EMAIL_RE.fullmatch(contact_email)):
        return err("Enter a valid contact email or leave it blank.", 400, error_code="INVALID_COMPLAINT_EMAIL")
    if not consent:
        return err("Confirm that you understand how this report is handled.", 400, error_code="COMPLAINT_CONSENT_REQUIRED")
    scan_facts = None
    if scan_id:
        if len(scan_id) <= 32:
            scan_facts = _build_scan_facts(scan_id, user_id)
        if not scan_facts:
            return err("The selected NexGuard scan record was not found in your account.", 404,
                       error_code="SCAN_NOT_FOUND",
                       next_action="Sign in to link one of your saved scans, or leave Linked Scan empty.")
    reference = "NGC-" + secrets.token_hex(6).upper()
    tracking_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(tracking_token.encode("ascii")).hexdigest()
    db.create_complaint(reference, token_hash, category, incident_date or None,
                        suspect_identifier, description, loss_amount, evidence_notes,
                        contact_email or None, user_id,
                        scan_id=scan_facts["scan_id"] if scan_facts else None,
                        scan_facts=scan_facts,
                        draft_text=edited_draft or None)
    row = db.get_complaint_for_tracking(reference, token_hash)
    if row:
        notification = (
            f"Complaint reference: {reference}\nTime: {row['created_at']}\nCategory: {category}\n"
            f"Incident date: {incident_date or 'Not provided'}\nContact email: {contact_email or 'Not provided'}\n"
            f"Loss amount: {loss_amount or 'Not provided'}\nSuspect identifier: {suspect_identifier}\n"
            f"Description:\n{description}\n\nEvidence notes:\n{evidence_notes or 'None provided'}\n"
            f"\nScan ID: {scan_facts['scan_id'] if scan_facts else 'Not provided'}"
        )
    email_sent = notify_operator("complaint", row["id"], "NexGuard complaint received", notification) if row else False
    response_message = ("Your report was saved and an email copy was sent to the NexGuard team. Save your private tracking code; it is shown only once."
                        if email_sent else "Your report was saved, but the team email copy could not be sent. Save your private tracking code; it is shown only once.")
    return jsonify(message=response_message,
                   email_delivery="sent" if email_sent else "failed",
                   tracking_token=tracking_token, complaint=public_complaint(row)), 201


def _parse_tracking_request():
    data, body_err = _read_bounded_json(8 * 1024, "TRACKING_REQUEST_TOO_LARGE", "INVALID_TRACKING_REQUEST", "Enter your complaint reference and tracking code.")
    if body_err is not None:
        return None, None, body_err
    ref_raw, ok_ref = _opt_str(data, "reference")
    tok_raw, ok_tok = _opt_str(data, "tracking_token")
    if not ok_ref or not ok_tok:
        return None, None, err("Enter your complaint reference and tracking code.", 400, error_code="INVALID_TRACKING_REQUEST")
    reference = ref_raw.upper()
    token = tok_raw
    if not re.fullmatch(r"NGC-[A-F0-9]{12}", reference) or not re.fullmatch(r"[A-Za-z0-9_-]{40,50}", token):
        return None, None, err("No complaint matched those details.", 404, error_code="COMPLAINT_NOT_FOUND")
    ref_key = hashlib.sha256(reference.encode("ascii")).hexdigest()
    if rate_limit_exceeded("complaint_ref", ref_key, 8, window_seconds=600):
        return None, None, err(
            "Too many tracking attempts for this reference. Please wait 10 minutes before trying again.",
            429,
            error_code="COMPLAINT_RATE_LIMITED",
            next_action="Verify your reference and one-time tracking code before retrying.",
        )
    return reference, hashlib.sha256(token.encode("ascii")).hexdigest(), None


@app.post("/api/complaints/status")
def track_complaint():
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Server-side complaint tracking is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    reference, token_hash, error_resp = _parse_tracking_request()
    if error_resp is not None:
        return error_resp
    row = db.get_complaint_for_tracking(reference, token_hash)
    if not row:
        return err("No complaint matched those details.", 404, error_code="COMPLAINT_NOT_FOUND")
    return jsonify(complaint=public_complaint(row))


@app.delete("/api/complaints/status")
def delete_complaint():
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Server-side complaint deletion is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    reference, token_hash, error_resp = _parse_tracking_request()
    if error_resp is not None:
        return error_resp
    if not db.delete_complaint_for_tracking(reference, token_hash):
        return err("No complaint matched those details.", 404, error_code="COMPLAINT_NOT_FOUND")
    return jsonify(message="Your complaint and its tracking record were deleted.", reference=reference)


def admin_complaints_authorized():
    expected = os.environ.get("NEXGUARD_ADMIN_TOKEN", "").strip()
    supplied = request.headers.get("X-Admin-Token", "")
    return bool(
        len(expected) >= 16
        and supplied
        and hmac.compare_digest(expected.encode("utf-8"), supplied.encode("utf-8"))
    )


def _admin_actor():
    supplied = request.headers.get("X-Admin-Token", "")
    digest = hashlib.sha256(supplied.encode("utf-8")).hexdigest()[:8] if supplied else "none"
    return f"staff:{digest}"


def _require_admin(route_name):
    ip_key = request.remote_addr or "unknown"
    if db.rate_limit_is_blocked("admin_auth_fail", ip_key, 10, window_seconds=600):
        db.log_admin_action("admin_auth_locked", route_name, f"ip:{_ip_hash()}", "too many failed staff auth attempts")
        return err("Too many failed staff authentication attempts. Please try again later.", 429,
                   error_code="ADMIN_RATE_LIMITED")
    if admin_complaints_authorized():
        return None
    db.record_rate_limit_hit("admin_auth_fail", ip_key, window_seconds=600)
    db.log_admin_action("admin_auth_denied", route_name, f"ip:{_ip_hash()}", "missing or invalid staff token")
    return err("Staff access is not configured or was denied.", 401, error_code="ADMIN_UNAUTHORIZED")


@app.get("/api/admin/complaints")
def admin_list_complaints():
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Complaint persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    denied = _require_admin("list_complaints")
    if denied is not None:
        return denied
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    limit = max(1, min(request.args.get("limit", 50, type=int), 100))
    status_filter = request.args.get("status", "").strip().lower() or None
    if status_filter and status_filter not in db.COMPLAINT_STATUSES:
        return err("Choose a valid complaint status.", 400, error_code="INVALID_COMPLAINT_STATUS")
    rows = db.list_complaints(limit, status_filter)
    db.log_admin_action("list_complaints", status_filter or "all", _admin_actor(), f"returned {len(rows)} rows")
    return jsonify(complaints=[dict(public_complaint(r, include_draft=False),
                                    suspect_identifier=r["suspect_identifier"], description=r["description"],
                                    incident_date=r["incident_date"], loss_amount=r["loss_amount"],
                                    evidence_notes=r["evidence_notes"], contact_email=r["contact_email"])
                               for r in rows])


@app.patch("/api/admin/complaints/<complaint_ref>")
def admin_update_complaint(complaint_ref):
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Complaint persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    denied = _require_admin("update_complaint")
    if denied is not None:
        return denied
    db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
    ref_upper = complaint_ref.strip().upper()
    if not re.fullmatch(r"NGC-[A-F0-9]{12}", ref_upper):
        return err("Complaint not found.", 404, error_code="COMPLAINT_NOT_FOUND")
    data, body_err = _read_bounded_json(8 * 1024, "COMPLAINT_UPDATE_TOO_LARGE", "INVALID_COMPLAINT_UPDATE", "Invalid complaint update.")
    if body_err is not None:
        return body_err
    status, ok_status = _opt_str(data, "status")
    note, ok_note = _opt_str(data, "note")
    if not ok_status or not ok_note or "\x00" in status or "\x00" in note:
        return err("Invalid complaint update.", 400, error_code="INVALID_COMPLAINT_UPDATE")
    status = status.lower()
    if status not in db.COMPLAINT_STATUSES or len(note) > 500:
        return err("Choose a valid status and keep the update note under 500 characters.", 400,
                   error_code="INVALID_COMPLAINT_STATUS")
    if _contains_sensitive_secret(note):
        return err("Staff notes must not include OTPs, PINs, passwords, CVVs, or card numbers.", 400,
                   error_code="COMPLAINT_SENSITIVE_DATA_BLOCKED")
    actor = _admin_actor()
    if not db.update_complaint_status(ref_upper, status, note, actor=actor):
        db.log_admin_action("update_complaint_not_found", ref_upper, actor, "complaint not found")
        return err("Complaint not found.", 404, error_code="COMPLAINT_NOT_FOUND")
    db.log_admin_action("update_complaint", ref_upper, actor, f"status={status}")
    return jsonify(message="Complaint status updated.")


@app.get("/api/admin/support")
def admin_list_support():
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Support message persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    denied = _require_admin("list_support")
    if denied is not None:
        return denied
    limit = max(1, min(request.args.get("limit", 50, type=int), 100))
    rows = db.list_support_messages(limit)
    db.log_admin_action("list_support", "support_messages", _admin_actor(), f"returned {len(rows)} rows")
    return jsonify(messages=[
        {"id": r["id"], "name": r["name"], "email": r["email"], "topic": r["topic"],
         "message": r["message"], "created_at": r["created_at"], "scan_id": r["scan_id"],
         "scan_facts": json.loads(r["scan_facts_json"]) if r["scan_facts_json"] else None}
        for r in rows
    ])

@app.post("/api/logout")
@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify(message="Logged out.")

@app.get("/api/me")
def me():
    user_id = session.get("user_id")
    if user_id is None:
        return jsonify(user=None)
    user = db.get_user_by_id(user_id)
    if not user:
        session.clear()
        return jsonify(user=None)
    return jsonify(user={"id": user["id"], "email": user["email"], "username": user["username"]})

# ---------- decision logic ----------
FILE_CACHE_HOURS = int(os.environ.get("FILE_CACHE_HOURS", "168"))   # re-scan same local file after 7 days (new signatures)
FILE_EXTERNAL_CACHE_HOURS = int(os.environ.get("FILE_EXTERNAL_CACHE_HOURS", "24"))
URL_CACHE_HOURS = int(os.environ.get("URL_CACHE_HOURS", "24"))      # link reputation changes fast
BAD_TYPES = ("known_bad_url", "known_malware_hash")


def _coverage_summary(engines):
    completed = sum(1 for e in engines if e["status"] in ("completed", "warning_found", "cached"))
    total = len(engines)
    partial = completed < total
    return {
        "completed": completed,
        "total": total,
        "summary": f"{completed} of {total} checks completed",
        "partial": partial,
        "engines": engines,
    }


def _url_coverage(url_result):
    src = url_result.get("source_statuses", {})
    indicators = url_result.get("indicators", [])
    bl_status = src.get("blocklist", "unavailable")
    if bl_status == "completed" and src.get("blocklist_hit"):
        bl_status = "warning_found"
    gsb_status = src.get("safe_browsing", "unavailable")
    if gsb_status == "completed" and src.get("gsb_hit"):
        gsb_status = "warning_found"
    phishtank_status = src.get("phishtank", "unavailable")
    if phishtank_status == "completed" and src.get("phishtank_hit"):
        phishtank_status = "warning_found"
    age_status = src.get("domain_age", "unavailable")
    age_cached = bool(src.get("domain_age_cached"))
    if age_status in ("completed", "cached") and src.get("domain_age_hit"):
        age_status = "warning_found"
    heuristics_hit = bool(src["heuristics_hit"]) if "heuristics_hit" in src else any(
        i.get("type") == "suspicious_url" and i.get("source") != "RDAP Domain Registration" for i in indicators
    )
    age_days = src.get("domain_age_days")
    ext_config = (url_result or {}).get("external_lookups", {}).get("configured", {})
    safe_browsing_detail = {
        "warning_found": "Google Safe Browsing reported a threat match.",
        "completed": "Checked Google Safe Browsing API with no match.",
        "cached": "Using a cached Google Safe Browsing result; no request was made.",
        "rate_limited": "Google Safe Browsing budget was reached.",
        "quota_exhausted": "Google Safe Browsing daily budget was reached.",
        "timed_out": "Google Safe Browsing request timed out.",
        "failed": "Google Safe Browsing request failed or was rate-limited.",
        "not_run": "Not run because external lookup consent was off.",
    }.get(gsb_status, "Google Safe Browsing API key is not configured.")
    if gsb_status == "not_run" and not ext_config.get("safe_browsing"):
        safe_browsing_detail += " The provider is not configured."
    phishtank_detail = {
        "warning_found": "PhishTank marked this URL as verified phishing.",
        "completed": "Checked the PhishTank URL reputation API with no match.",
        "cached": "Using a cached PhishTank result; no request was made.",
        "rate_limited": "PhishTank rate limit was reached.",
        "quota_exhausted": "PhishTank daily budget was reached.",
        "timed_out": "PhishTank lookup timed out.",
        "failed": "PhishTank lookup failed or was rate-limited.",
        "not_run": "Not run because external lookup consent was off.",
    }.get(phishtank_status, "PhishTank API key is not configured.")
    if phishtank_status == "not_run" and not ext_config.get("phishtank"):
        phishtank_detail += " The provider is not configured."
    engines = [
        {
            "id": "url_heuristics",
            "name": "URL Structure & Lookalike Checks",
            "scope": "local",
            "status": "warning_found" if heuristics_hit else "completed",
            "detail": "Flagged structural or lookalike risk signals without visiting the URL." if heuristics_hit
            else "Analyzed link format, brand imitation, and scam keywords without visiting the URL.",
        },
        {
            "id": "blocklist",
            "name": "Local Threat Feed",
            "scope": "local",
            "status": bl_status,
            "detail": "Matched in local phishing/malware blocklist." if bl_status == "warning_found"
            else ("Checked against local phishing/malware blocklist." if bl_status == "completed"
                  else "Local threat blocklist file is missing or unreadable."),
        },
        {
            "id": "safe_browsing",
            "name": "Google Safe Browsing",
            "scope": "external",
            "status": gsb_status,
            "detail": safe_browsing_detail,
        },
        {
            "id": "phishtank",
            "name": "PhishTank",
            "scope": "external",
            "status": phishtank_status,
            "detail": phishtank_detail,
        },
        {
            "id": "domain_age",
            "name": "Domain Age / RDAP",
            "scope": "external",
            "status": age_status,
            "detail": (
                "Domain-age lookup is not applicable to raw IP addresses."
                if age_status == "unavailable" and src.get("domain_age_raw_ip")
                else "RDAP record returned no domain registration date."
                if age_status == "unavailable" and src.get("domain_age_missing_date")
                else {
                    "warning_found": f"Registered {age_days} day(s) ago (newly created domain)." + (" Cached RDAP result; no request was made for this scan." if age_cached else ""),
                    "completed": f"Domain registered {age_days} day(s) ago via RDAP.",
                    "cached": f"Using cached RDAP registration data ({age_days} day(s)); no request was made for this scan.",
                    "not_run": "Not run because external lookup consent was off.",
                    "timed_out": "RDAP domain-age lookup timed out.",
                    "failed": "RDAP domain-age lookup failed.",
                }.get(age_status, "Domain-age lookup is unavailable.")
            ),
        },
    ]
    return _coverage_summary(engines + list(url_result.get("extra_engines", [])))


def _inconclusive_details(kind, errors, engines, url_result=None):
    timed_out = [e["name"] for e in engines if e["status"] == "timed_out"]
    unavailable = [e["name"] for e in engines if e["status"] == "unavailable"]
    failed = [e["name"] for e in engines if e["status"] == "failed"]
    not_run = [e["name"] for e in engines if e["status"] == "not_run"]

    if kind == "URL":
        src = (url_result or {}).get("source_statuses", {})
        ext_timed_out = [
            label for key, label in (("safe_browsing", "Google Safe Browsing"), ("phishtank", "PhishTank"))
            if src.get(key) == "timed_out"
        ]
        ext_failed = [
            label for key, label in (("safe_browsing", "Google Safe Browsing"), ("phishtank", "PhishTank"))
            if src.get(key) == "failed"
        ]
        if ext_timed_out and src.get("blocklist") != "completed":
            return (
                "ENGINE_TIMEOUT",
                "Some extra threat lists did not respond in time.",
                [
                    "We couldn't check this against an extra threat list — the risk level above already reflects everything we were able to check.",
                    "Try scanning the link again in a few moments.",
                    "Do not open or enter passwords on this link until more checks complete.",
                ],
            )
        if ext_failed and src.get("blocklist") != "completed":
            return (
                "SCAN_ENGINE_ERROR",
                "Some extra threat lists were temporarily unavailable.",
                [
                    "We couldn't check this against an extra threat list — the risk level above already reflects everything we were able to check.",
                    "Wait briefly and try scanning again.",
                    "Do not open or enter passwords on this link until more checks complete.",
                ],
            )
        note = "Some extra online threat lists were not available for this scan."
        return (
            "MISSING_THREAT_FEED",
            note,
            [
                "We couldn't check this against an extra threat list — the risk level above already reflects everything we were able to check.",
                "Do not visit or trust this URL based on limited checks alone.",
            ],
        )

    if timed_out:
        return (
            "ENGINE_TIMEOUT",
            f"Timed out: {', '.join(timed_out)} did not finish in time.",
            [
                "Retry the scan after the scanner is available.",
                "Do not open or execute this file until the timed-out engine completes.",
            ],
        )
    if failed or errors:
        return (
            "SCAN_ENGINE_ERROR",
            f"Engine error in {', '.join(failed) if failed else 'scanner'}. Please try again.",
            [
                "Check YARA availability and scan diagnostics on /api/health.",
                "Treat the file as untrusted until a clean, complete scan finishes.",
            ],
        )
    deep_not_run = [e["name"] for e in engines
                    if e.get("id") in ("yara", "apk_permissions") and e.get("status") == "not_run"]
    if deep_not_run:
        return (
            "ARCHIVE_SAFETY_LIMIT",
            f"Deep scanning ({', '.join(deep_not_run)}) was skipped because bounded archive safety limits were exceeded.",
            [
                "Review the bounded archive warnings; do not extract or run this archive automatically.",
                "Treat containers exceeding safe size, ratio, or entry-count limits as untrusted.",
            ],
        )
    return (
        "ENGINE_UNAVAILABLE",
        f"Missing: {', '.join(unavailable or not_run or ['a completed malware check'])}.",
        [
            "Install the project requirements so the configured YARA rules can run, or retry later.",
            "Treat the item as untrusted; a completed limited ruleset still cannot prove safety.",
        ],
    )


def decide(indicators, errors, engine_ready, kind, engines=None, url_result=None):
    """engine_ready means at least one relevant detection check completed successfully."""
    risk = compute_risk(indicators)
    engines = engines or []
    partial = any(e["status"] not in ("completed", "warning_found", "cached") for e in engines)
    if any(i["type"] in BAD_TYPES for i in indicators):
        next_actions = [
            "Do not open, install, or visit this item.",
            "Delete or quarantine it and warn anyone who sent it if they may be compromised.",
        ]
        return "threat_detected", risk["level"], risk["score"], None, None, next_actions
    if indicators and kind != "URL":
        reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
        return "warnings_found", risk["level"], risk["score"], f"Warning signs found ({note}) Do not treat this item as safe.", reason, next_actions
    if indicators and kind == "URL":
        reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
        return "inconclusive", risk["level"], risk["score"], f"Warning signs found, but reputation feeds did not run ({note})", reason, next_actions
    if engine_ready:
        if partial:
            unavailable = [e["name"] for e in engines if e["status"] not in ("completed", "warning_found", "cached")]
            note = f"Partial scan: {', '.join(unavailable)} did not run. 'No threat detected' does not prove this item is safe."
            next_actions = [
                "Review the scan coverage panel to see which checks were skipped or unavailable.",
                "Treat unknown items cautiously; no single check guarantees safety.",
            ]
        else:
            note = None
            next_actions = [
                "Open items only from trusted sources; NexGuard checks do not replace device security software.",
            ]
        return "no_detection", risk["level"], risk["score"], note, None, next_actions
    if errors and not indicators and kind != "URL":
        reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
        return "scan_error", "UNDETERMINED", None, note, reason, next_actions
    reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
    return "inconclusive", "UNDETERMINED", None, note, reason, next_actions


def run_engines(path, name, sha, kind):
    # Bounded structure, archive, and macro header checks run first so oversized/malicious containers do not hit deeper scanners.
    file_part = analyze_file(path, name, sha)
    archive_info = file_part.get("archive", {"status": "not_applicable", "detail": "", "stop_deep_scan": False})
    macro_info = file_part.get("macro", {"status": "not_applicable", "detail": ""})
    stop_deep_scan = bool(archive_info.get("stop_deep_scan"))

    parts = [file_part]
    apk_part = None
    if stop_deep_scan:
        yar = {"indicators": [], "error": None, "ran": False, "engine_status": "not_run"}
        if kind == "APK":
            apk_part = {"indicators": [], "metadata": None, "error": None, "engine_status": "not_run"}
    else:
        ex = ThreadPoolExecutor(max_workers=2 if kind == "APK" else 1)
        apk_timed_out = False
        try:
            f_yara = None if HOSTED_RUNTIME else ex.submit(yara_scan.yara_scan, path)
            f_apk = ex.submit(apk_analyzer.apk_analyze_basic if HOSTED_RUNTIME else apk_analyzer.apk_analyze, path) if kind == "APK" else None
            yar = f_yara.result() if f_yara else {"indicators": [], "error": None, "ran": False, "engine_status": "unavailable"}
            if f_apk is not None:
                try:
                    apk_part = f_apk.result(timeout=60)
                except FuturesTimeoutError:
                    apk_timed_out = True
                    apk_part = {"indicators": [], "metadata": None, "error": "APK analysis timed out.", "engine_status": "timed_out"}
                parts.append(apk_part)
        finally:
            ex.shutdown(wait=not apk_timed_out, cancel_futures=apk_timed_out)
    parts += [yar]
    indicators = [i for p in parts for i in p.get("indicators", [])]
    errors = [p["error"] for p in parts if p.get("error")]

    file_struct_warn = any(i.get("type") == "extension_mismatch" for i in file_part.get("indicators", []))
    yara_status = "warning_found" if yar.get("indicators") else yar.get("engine_status", "completed" if yar.get("ran") else "unavailable")

    engines = [
        {
            "id": "file_structure",
            "name": "File Structure & Fingerprint",
            "scope": "local",
            "status": "warning_found" if file_struct_warn else "completed",
            "detail": "Flagged extension mismatch or disguised file header." if file_struct_warn
            else "Checked file fingerprint, file header, and disguised extensions.",
        },
        {
            "id": "yara",
            "name": "Pattern Check",
            "scope": "local",
            "status": yara_status,
            "detail": yar.get("error") or (
                "Not available on this hosted setup." if HOSTED_RUNTIME and yara_status == "unavailable" else
                "Skipped because archive safety limits were exceeded." if yara_status == "not_run"
                else ("Matched suspicious pattern(s) in the file." if yara_status == "warning_found"
                      else ("Checked for suspicious patterns in the file. This is one signal among several — it can't prove a file is safe on its own." if yar.get("ran")
                            else "Pattern check is unavailable right now."))
            ),
        },
    ]
    if HOSTED_RUNTIME and not stop_deep_scan:
        extension = os.path.splitext(name)[1].lstrip(".").lower()
        format_info = static_formats.inspect(path, extension)
        if format_info:
            engines.append({"id": "static_format", "name": "Static format inspection", "scope": "local",
                            "status": format_info["status"], "detail": format_info["detail"]})
            if format_info["status"] == "warning_found":
                indicators.append({"type": "suspicious_file", "severity": "medium", "title": "PDF contains active-content indicators",
                                   "evidence": format_info["detail"]})
    if archive_info.get("status", "not_applicable") != "not_applicable":
        engines.append({
            "id": "archive_inspection",
            "name": "Archive Inspection",
            "scope": "local",
            "status": archive_info["status"],
            "detail": archive_info["detail"],
        })
    if macro_info.get("status", "not_applicable") != "not_applicable":
        engines.append({
            "id": "office_macro",
            "name": "Office Macro Inspection",
            "scope": "local",
            "status": macro_info["status"],
            "detail": macro_info["detail"],
        })
    if kind == "APK":
        if stop_deep_scan:
            apk_status = "not_run"
        elif not HOSTED_RUNTIME and not apk_analyzer.AVAILABLE:
            apk_status = "unavailable"
        elif apk_part and apk_part.get("engine_status") == "timed_out":
            apk_status = "timed_out"
        elif apk_part and apk_part.get("error"):
            apk_status = "failed"
        elif apk_part and apk_part.get("indicators"):
            apk_status = "warning_found"
        else:
            apk_status = "completed"
        engines.append({
            "id": "apk_permissions",
            "name": "APK Manifest & Permissions" if HOSTED_RUNTIME else "APK Manifest, Cert & Permissions",
            "scope": "local",
            "status": apk_status,
            "detail": (apk_part or {}).get("error") or (
                "Skipped because bounded archive safety limits were exceeded." if apk_status == "not_run"
                else ("Flagged sensitive permissions, debug settings, debug certificate, or exported providers." if apk_status == "warning_found"
                      else ("Read package metadata, signing cert fingerprint, exported components, and permissions statically. Does not prove app authenticity." if apk_status == "completed"
                            else "Androguard is unavailable."))
            ),
        })
    return indicators, errors, bool(yar.get("ran")), engines, (apk_part or {}).get("metadata") if kind == "APK" else None

def fresh_row(key, hours, user_id, blocklist_mtime=None):
    """Saved result if it is still trustworthy, else None (inconclusive / error / too old results are scanned again)."""
    row = db.find(key, user_id)
    if not row:
        return None, False
    try:
        created = datetime.fromisoformat(row["created_at"])
        age_h = (datetime.now(timezone.utc) - created).total_seconds() / 3600
    except ValueError:
        created = None
        age_h = 1e9
    if blocklist_mtime is not None and (created is None or created.timestamp() < blocklist_mtime):
        return None, True             # new feed data must be checked right away
    if row["status"] in ("inconclusive", "scan_error") or age_h > hours:
        return None, True            # exists, but must be re-checked (update the same row)
    if row["target_type"] in ("FILE", "APK"):
        try:
            meta = json.loads(row["meta_json"] or "{}") if "meta_json" in row.keys() else {}
            old_engines = meta.get("coverage", {}).get("engines", [])
            if any(engine.get("id") == "clamav" for engine in old_engines):
                return None, True    # re-evaluate legacy results from the ClamAV-required verdict policy
        except (TypeError, ValueError):
            return None, True
    return row, True

# ---------- routes ----------
@app.get("/api/health")
def health():
    return jsonify(status="ok",
                   scanPolicyVersion=3,
                   authPolicyVersion=3,
                   capabilities=backend_capabilities(),
                   engines={"yara": yara_scan.AVAILABLE,
                            "circl_hashlookup": True, "malwarebazaar": file_hash_reputation.configured()["malwarebazaar"],
                            "apk_permissions": HOSTED_RUNTIME or apk_analyzer.AVAILABLE, "qr_decoder": qr_analyzer.AVAILABLE,
                            "browser_qr_decoder": True},
                   mail={"configured": MAIL_STATUS["configured"], "provider": MAIL_STATUS["provider"],
                         "user": MAIL_STATUS["user"],
                         "host": "smtp.gmail.com" if MAIL_STATUS["provider"] == "smtp" else None,
                         "port": MAIL_STATUS["port"] if MAIL_STATUS["provider"] == "smtp" else None},
                   details={"yara_error": None if yara_scan.AVAILABLE else "YARA rules are unavailable.",
                            "url_sources": url_analyzer.sources()})

@app.get("/api/providers")
def providers_status():
    """Public, key-free provider configuration and deployment limits."""
    url_src = url_analyzer.sources()
    hash_cfg = file_hash_reputation.configured()
    providers = [
        {"id": "circl_hashlookup", "configured": bool(hash_cfg["circl_hashlookup"]),
         "dataSent": "sha256_only", "limit": "Hash lookup only; consent required."},
        {"id": "malwarebazaar", "configured": bool(hash_cfg["malwarebazaar"]),
         "dataSent": "sha256_only", "limit": "Hash lookup only; consent required."},
        {"id": "safe_browsing", "configured": bool(url_src["safe_browsing"]),
         "dataSent": "url", "limit": "URL reputation lookup; consent required."},
        {"id": "phishtank", "configured": bool(url_src["phishtank"]),
         "dataSent": "url", "limit": "URL reputation lookup; consent required."},
        {"id": "rdap", "configured": True, "dataSent": "domain",
         "limit": "Domain registration metadata; consent required."},
        {"id": "local_blocklist", "configured": bool(url_src["blocklist"]),
         "dataSent": "none", "limit": "Local feed only; no provider request."},
        {"id": "metadefender", "configured": metadefender.configured(), "dataSent": "file_with_consent",
         "limit": "Up to 4 MB on hosted deployments; separate file-sharing consent required."},
    ]
    providers.extend({"id": name, **info} for name, info in reputation.configuration().items())
    return jsonify(providers=providers,
                   binaryUploads={"enabled": bool(backend_capabilities()["fileScan"]),
                                  "maxUploadMb": backend_capabilities()["maxUploadMb"]})

def scan_upload(kind):
    if HOSTED_DISABLE_UPLOADS:
        return err(
            "Binary file and APK uploads are disabled in this hosted deployment.",
            403,
            error_code="BINARY_UPLOADS_DISABLED",
            next_action=f"Run NexGuard locally on your computer (start_nexguard.bat) to scan files or APKs up to {MAX_MB} MB with the available static checks.",
        )
    raw_hosted = HOSTED_RUNTIME and request.mimetype == "application/octet-stream"
    cloud_consent = (request.headers.get("X-NexGuard-File-Consent", "") if raw_hosted else request.form.get("allow_file_sharing", "")).strip().lower() == "true"
    if HOSTED_RUNTIME and not cloud_consent:
        return err("File sharing consent is required for hosted scanning.", 400, error_code="FILE_SHARING_CONSENT_REQUIRED")
    f = (FileStorage(stream=request.stream, filename=unquote(request.headers.get("X-NexGuard-Filename", "")))
         if raw_hosted else request.files.get("file"))
    if not f or not f.filename:
        return err("No file was sent.", 400, error_code="NO_FILE_SENT",
                   next_action="Choose a file and try again.")
    name = os.path.basename(f.filename)[:200]
    if not name.strip(" .\t\r\n"):
        return err("Please choose a valid filename.", 400, error_code="INVALID_FILENAME",
                   next_action="Rename the file with standard letters or numbers.")
    ext = os.path.splitext(name)[1].lstrip(".").lower()
    if ext not in ALLOWED_EXT:
        return err("This file type is not supported.", 400, error_code="UNSUPPORTED_FILE_TYPE",
                   next_action="Upload a supported document, archive, executable, or APK file.")
    if kind == "APK" and ext != "apk":
        return err("Please send a file with an .apk extension.", 400, error_code="INVALID_APK_EXTENSION",
                   next_action="Select a genuine .apk Android package file.")
    # Multipart values are strings; only an explicit literal true opts in.
    allow_external = (request.headers.get("X-NexGuard-Hash-Consent", "") if raw_hosted else request.form.get("allow_external_lookups", "")).strip().lower() == "true"
    if not scan_lock.acquire(blocking=False):
        return err("Another scan is running. Please try again in a moment.", 429, error_code="SCAN_BUSY",
                   next_action="Wait a few seconds for the active scan to finish.")
    path = os.path.join(TMP_DIR, uuid.uuid4().hex)            # random name; the uploaded name is never used as a path
    try:
        f.save(path)
        file_size = os.path.getsize(path)
        if file_size == 0:
            return err("The uploaded file is empty.", 400, error_code="EMPTY_FILE",
                       next_action="Choose a non-empty file to scan.")
        file_limit_bytes = MAX_MB * UPLOAD_UNIT_BYTES
        if file_size > file_limit_bytes:
            size_message = hosted_file_upload_limit_message() if HOSTED_RUNTIME else f"This file is too large. The limit is {MAX_MB} MB."
            return err(size_message, 413, error_code="FILE_TOO_LARGE",
                       next_action=f"Choose a file of {MAX_MB} MB or smaller.")
        sha = get_sha256(path)
        user_id = session.get("user_id")
        owner_key = str(user_id) if user_id is not None else "guest"
        has_double_ext = bool(file_analyzer.DOC_THEN_PROGRAM.search(name))
        key = f"{owner_key}:f:{kind}:{ext}:de{1 if has_double_ext else 0}:{sha}:{'external' if allow_external else 'local'}:cloud{int(cloud_consent)}"  # isolate consent scopes
        cache_hours = FILE_EXTERNAL_CACHE_HOURS if allow_external else FILE_CACHE_HOURS
        row, exists = fresh_row(key, cache_hours, user_id)
        if row and allow_external and _file_external_cache_stale(row):
            row = None
        if row:                                                # same fingerprint seen recently: do NOT scan again
            db.touch(key, user_id)
            return jsonify(db.public(db.find(key, user_id), already=True))
        diag_id = new_diagnostics_id()
        indicators, errors, ready, engines, apk_info = run_engines(path, name, sha, kind)
        if HOSTED_RUNTIME:
            cloud = metadefender.scan_file_cached(path, sha, owner_key, consent=cloud_consent, store=db)
            engines.append({"id": "metadefender", "name": "MetaDefender Cloud", "scope": "external",
                            "status": "warning_found" if cloud["verdict"] in ("match", "context") else "completed" if cloud["status"] == "ok" else cloud["status"],
                            "detail": cloud["summary"]})
            if cloud["verdict"] == "match":
                indicators.append({"type": "known_malware_hash", "severity": "high", "title": "MetaDefender reported a threat",
                                   "evidence": cloud["summary"], "source": "MetaDefender Cloud"})
            elif cloud["verdict"] == "context":
                indicators.append({"type": "suspicious", "severity": "medium", "title": "MetaDefender reported a suspicious result",
                                   "evidence": cloud["summary"], "source": "MetaDefender Cloud"})
            ready = cloud["status"] == "ok"
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_ext = pool.submit(file_hash_reputation.lookup_sha256, sha, consent=allow_external, store=db)
            f_vt = pool.submit(reputation.lookup, "virustotal", sha, consent=allow_external, store=db)
            f_mh = pool.submit(reputation.lookup, "meta_hash", sha, consent=allow_external, store=db)
            f_ha = pool.submit(reputation.lookup, "hybrid_hash", sha, consent=allow_external, store=db)
            external_hash = f_ext.result()
            vt = f_vt.result()
            mh = f_mh.result()
            hybrid = f_ha.result()
        external_hash["provider_results"].extend([vt, mh, hybrid])
        engines.append({"id": "hybrid_hash", "name": "Hybrid Analysis online check", "scope": "external",
                        "status": "warning_found" if hybrid["verdict"] in ("match", "context") else "completed" if hybrid["status"] == "ok" else "not_run" if hybrid["status"] in ("skipped_no_consent", "not_run") else "unavailable" if hybrid["status"] == "not_configured" else hybrid["status"],
                        "detail": hybrid["summary"]})
        if hybrid["verdict"] == "match":
            indicators.append({"type": "known_malware_hash", "severity": "high", "title": "Hybrid Analysis historical report indicates malware", "evidence": hybrid["summary"], "source": "Hybrid Analysis"})
        engines.append({"id": "meta_hash", "name": "MetaDefender online check", "scope": "external",
                        "status": "warning_found" if mh["verdict"] in ("match", "context") else "completed" if mh["status"] == "ok" else "not_run" if mh["status"] == "skipped_no_consent" else "unavailable" if mh["status"] == "not_configured" else mh["status"],
                        "detail": mh["summary"]})
        if mh["verdict"] == "match":
            indicators.append({"type": "known_malware_hash", "severity": "high", "title": "MetaDefender hash report reports a threat", "evidence": mh["summary"], "source": "MetaDefender Cloud"})
        engines.append({"id": "virustotal", "name": "VirusTotal online check", "scope": "external",
                        "status": "warning_found" if vt["verdict"] in ("match", "context") else "completed" if vt["status"] == "ok" else "not_run" if vt["status"] == "skipped_no_consent" else "unavailable" if vt["status"] == "not_configured" else vt["status"],
                        "detail": vt["summary"]})
        if vt["verdict"] == "match":
            indicators.append({"type": "known_malware_hash", "severity": "high", "title": "VirusTotal hash report includes malicious detections", "evidence": vt["summary"], "source": "VirusTotal"})
        indicators.extend(external_hash["indicators"])
        engines.extend(external_hash["engines"])
        # CIRCL is contextual known-file information, not a malware verdict engine.
        # A completed YARA run or MalwareBazaar hash lookup can support a bounded result.
        mb_status = external_hash.get("statuses", {}).get("malwarebazaar")
        ready = ready or mb_status in ("completed", "warning_found")
        if HOSTED_RUNTIME and cloud["status"] != "ok":
            ready = False
        status, level, score, note, reason, next_actions = decide(indicators, errors, ready, kind, engines=engines)
        coverage = _coverage_summary(engines)
        risk = compute_risk(indicators)
        why_breakdown = build_why_breakdown(indicators, risk)
        meta = {
            "diagnostics_id": diag_id,
            "inconclusive_reason": reason,
            "next_actions": next_actions,
            "partial_result": coverage["partial"],
            "coverage": coverage,
            "why_breakdown": why_breakdown,
            "external_lookups": external_hash,
        }
        if HOSTED_RUNTIME:
            meta["external_lookups"]["file_provider"] = cloud
        if apk_info:
            meta["apk_info"] = apk_info
        if exists:
            row = db.update(key, name, file_size, status, level, score, note, indicators, user_id, meta=meta)
        else:
            row = db.save(key, kind, name, file_size, sha, status, level, score, note, indicators, user_id, meta=meta)
        return jsonify(db.public(row))
    finally:
        scan_lock.release()
        if os.path.exists(path):
            try:
                os.remove(path)                                # the uploaded file is always deleted
            except OSError:
                pass

@app.post("/api/scan/file")
def scan_file():
    return scan_upload("FILE")

@app.post("/api/scan/apk")
def scan_apk():
    return scan_upload("APK")


def _file_external_cache_stale(row):
    try:
        meta = json.loads(row["meta_json"] or "{}") if row["meta_json"] else {}
    except (KeyError, TypeError, ValueError):
        return True
    ext = meta.get("external_lookups")
    if not isinstance(ext, dict) or ext.get("consented") is not True:
        return True
    if any(value in ("failed", "timed_out") for value in (ext.get("statuses") or {}).values()):
        return True
    current = file_hash_reputation.configured()
    if any(bool((ext.get("configured") or {}).get(key)) != bool(value) for key, value in current.items()):
        return True
    try:
        created = datetime.fromisoformat(row["created_at"])
        return (datetime.now(timezone.utc) - created).total_seconds() > FILE_EXTERNAL_CACHE_HOURS * 3600
    except (KeyError, TypeError, ValueError):
        return True


def _validate_and_normalize_url(raw_url):
    if not isinstance(raw_url, str):
        return None, None, None, err(
            "That does not look like one complete website address. Paste only one link, for example https://example.com",
            400, error_code="INVALID_URL",
            next_action="Provide one complete http:// or https:// website address.")
    url = raw_url.strip()
    if (url.count("://") > 1 or any(ch.isspace() for ch in url)
            or any(ch in url for ch in "()[]{}")):
        return None, None, None, err(
            "That does not look like one complete website address. Paste only one link, for example https://example.com",
            400, error_code="INVALID_URL",
            next_action="Remove extra spaces, brackets, or multiple links and try again.")
    if url and "://" not in url:
        url = "https://" + url                                 # people often type just example.com
    try:
        u = urlparse(url)
        host, _ = u.hostname, u.port                          # .port raises ValueError for a broken port
    except ValueError:
        return None, None, None, err(
            "Please send a complete http or https link.", 400,
            error_code="INVALID_URL_PORT",
            next_action="Check the port number and URL format, then try again.")
    if not url or len(url) > 2048 or u.scheme not in ("http", "https") or not host or not valid_url_hostname(host):
        return None, None, None, err(
            "That does not look like one complete website address. Paste only one link, for example https://example.com",
            400, error_code="INVALID_URL",
            next_action="Ensure the link uses http:// or https:// with a valid domain or IPv4 address.")
    if ("@" in u.path or "@" in u.query or "@" in u.fragment):
        return None, None, None, err(
            "That does not look like one complete website address. Paste only one link, for example https://example.com",
            400, error_code="INVALID_URL",
            next_action="Paste a clean URL without embedded @ characters in the path or query.")
    normal = f"{u.scheme}://{u.netloc.lower()}{u.path.rstrip('/')}{'?' + u.query if u.query else ''}"
    return url, host, normal, None


def _with_qr_coverage(payload, qr_info):
    """Attach QR decoding stage to coverage in the response without mutating cached URL rows."""
    payload["qr_info"] = qr_info
    cov = payload.get("coverage")
    if isinstance(cov, dict) and isinstance(cov.get("engines"), list):
        qr_engine = {
            "id": "qr_decoder",
            "name": "QR Decode & Content Classifier",
            "scope": "local",
            "status": "completed",
            "detail": (
                "Decoded QR content via browser camera detector without visiting any link."
                if qr_info.get("decode_source") == "camera_detector"
                else "Decoded QR image locally without visiting or executing its payload."
            ),
        }
        payload["coverage"] = _coverage_summary([qr_engine] + list(cov["engines"]))
        payload["partial_result"] = payload["coverage"]["partial"]
    return payload


def _external_cache_stale(row):
    try:
        meta = json.loads(row["meta_json"] or "{}") if "meta_json" in row.keys() and row["meta_json"] else {}
    except ValueError:
        return True
    ext = meta.get("external_lookups")
    if not isinstance(ext, dict):
        return True
    statuses = ext.get("statuses") or {}
    if any(v in ("timed_out", "failed") for v in statuses.values()):
        return True
    if any(statuses.get(k) in ("completed", "warning_found") for k in ("safe_browsing", "phishtank")):
        try:
            created = datetime.fromisoformat(row["created_at"])
            if (datetime.now(timezone.utc) - created).total_seconds() > 1800:
                return True
        except (TypeError, ValueError):
            return True
    src = url_analyzer.sources()
    cached_cfg = ext.get("configured") or {}
    if bool(cached_cfg.get("safe_browsing")) != bool(src["safe_browsing"]):
        return True
    if bool(cached_cfg.get("phishtank")) != bool(src["phishtank"]):
        return True
    return False


def run_url_pipeline(raw_url, user_id=None, qr_info=None, allow_external_lookups=False):
    """Shared URL detection pipeline used by both /api/scan/url and QR->URL scans. Never visits the URL."""
    allow_external_lookups = allow_external_lookups is True
    url, host, normal, error_resp = _validate_and_normalize_url(raw_url)
    if error_resp is not None:
        return error_resp

    stateless = HOSTED_RUNTIME and not db.USE_POSTGRES
    if stateless:
        allow_external_lookups = False

    owner_key = str(user_id) if user_id is not None else "guest"
    scan_kind = "qr" if qr_info is not None else "u"
    key = owner_key + ":" + scan_kind + ":" + hashlib.sha256(normal.encode()).hexdigest() + (":external" if allow_external_lookups else ":local")
    blocklist = url_analyzer.blocklist_status()
    row, exists = (None, False) if stateless else fresh_row(key, URL_CACHE_HOURS, user_id, blocklist["mtime"])
    # Provider-specific cache expiry must be respected even when the overall
    # scan record is still fresh, especially for Safe Browsing cacheDuration.
    if row and allow_external_lookups:
        row = None
    if row:
        db.touch(key, user_id)
        payload = db.public(db.find(key, user_id), already=True)
        if qr_info is not None:
            _with_qr_coverage(payload, qr_info)
        return jsonify(payload)

    diag_id = new_diagnostics_id()
    r = analyze_url(url, allow_external_lookups=allow_external_lookups, store=db if not stateless else None)  # the link is NEVER visited
    extra = reputation.url_lookups(url, host, consent=allow_external_lookups, store=db)
    r["external_lookups"]["provider_results"].extend(extra)
    r["extra_engines"] = [{"id": p["provider"], "name": {"vt_url": "VirusTotal online check", "web_risk": "Google Web Risk", "otx": "AlienVault OTX", "abuseipdb": "AbuseIPDB", "urlscan": "urlscan historical search", "meta_url": "MetaDefender URL lookup"}[p["provider"]],
                         "scope": "external", "status": "warning_found" if p["verdict"] == "match" else "completed" if p["status"] == "ok" else "not_run" if p["status"] == "skipped_no_consent" else "unavailable" if p["status"] == "not_configured" else p["status"],
                         "detail": p["summary"]} for p in extra]
    for p in extra:
        if p["verdict"] == "match":
            r["indicators"].append({"type": "known_bad_url", "severity": "high", "title": "External reputation provider reported a threat", "evidence": p["summary"], "source": p["provider"]})
    errors = [r["error"]] if r["error"] else []
    coverage = _url_coverage(r)
    status, level, score, note, reason, next_actions = decide(
        r["indicators"], errors, r.get("ran", False), "URL", engines=coverage["engines"], url_result=r
    )
    risk = compute_risk(r["indicators"])
    why_breakdown = build_why_breakdown(r["indicators"], risk)

    pipeline_steps = list(r.get("pipeline_steps", []))
    model_status = "warning_found" if risk["score"] > 0 else "completed"
    pipeline_steps.append({
        "id": "model_prediction",
        "name": "Model prediction",
        "status": model_status,
        "summary": f"Heuristic risk model scored {risk['score']}/100 ({risk['level']}).",
    })
    if status == "threat_detected" or r["indicators"]:
        verdict_status = "warning_found"
    elif reason == "ENGINE_TIMEOUT":
        verdict_status = "timed_out"
    elif reason == "SCAN_ENGINE_ERROR":
        verdict_status = "failed"
    elif status == "inconclusive":
        verdict_status = "unavailable"
    else:
        verdict_status = "completed"
    pipeline_steps.append({
        "id": "final_verdict",
        "name": "Final verdict",
        "status": verdict_status,
        "summary": (
            f"Verdict: {status.replace('_', ' ')} ({level})."
            + (f" {note}" if note else "")
        ),
    })

    meta = {
        "diagnostics_id": diag_id,
        "inconclusive_reason": reason,
        "next_actions": next_actions,
        "partial_result": coverage["partial"],
        "coverage": coverage,
        "pipeline_steps": pipeline_steps,
        "why_breakdown": why_breakdown,
        "external_lookups": r.get("external_lookups"),
    }
    if qr_info is not None:
        # Keep QR scans identifiable in History without retaining decoded URLs,
        # paths, query parameters, or tokens embedded in QR payloads.
        meta["qr_info"] = {
            "content_type": qr_info.get("content_type"),
            "content_label": qr_info.get("content_label"),
            "safe_display": "",
            "is_url": True,
            "decode_source": qr_info.get("decode_source"),
            "code_count": 1,
        }

    if stateless:
        now = datetime.now(timezone.utc).isoformat()
        payload = db.public({
            "scan_id": "NG-" + uuid.uuid4().hex[:10].upper(), "status": status,
            "risk_level": level, "risk_score": score, "note": note,
            "target_name": host[:200], "target_type": "QR" if qr_info else "URL",
            "size_bytes": None, "sha256": None, "created_at": now, "last_seen_at": now,
            "times_submitted": 1, "indicators_json": json.dumps(r["indicators"]),
            "meta_json": json.dumps(meta),
        })
        payload["history_saved"] = False
        payload["external_lookup_unavailable"] = True
        if qr_info:
            _with_qr_coverage(payload, qr_info)
        return jsonify(payload)
    if exists:
        row = db.update(key, host[:200], None, status, level, score, note, r["indicators"], user_id, meta=meta)
    else:
        row = db.save(key, "QR" if qr_info is not None else "URL", host[:200], None, None, status, level, score, note, r["indicators"], user_id, meta=meta)
    payload = db.public(row)
    if qr_info is not None:
        _with_qr_coverage(payload, qr_info)
    return jsonify(payload)


@app.post("/api/scan/url")
def scan_url():
    data, body_err = _read_bounded_json(
        8 * 1024,
        "URL_TOO_LARGE",
        "INVALID_URL",
        "Send one complete website address in JSON, for example https://example.com.",
    )
    if body_err:
        return body_err
    return run_url_pipeline(data.get("url", ""), session.get("user_id"),
                            allow_external_lookups=data.get("allow_external_lookups") is True)


@app.post("/api/scan/qr")
def scan_qr():
    """Decode a QR code image (upload or camera frame) and, if it contains a URL, run the URL detection pipeline."""
    diag_id = new_diagnostics_id()
    f = request.files.get("file")
    if f and f.filename is not None:
        if HOSTED_RUNTIME or HOSTED_DISABLE_UPLOADS:
            return err(
                "QR images are decoded in your browser and are not accepted by this hosted API.",
                403,
                error_code="BINARY_UPLOADS_DISABLED",
                next_action="Decode the QR image in your browser and submit only the decoded text.",
                diagnostics_id=diag_id,
            )
        if not os.path.basename(f.filename)[:200].strip(" .\t\r\n"):
            return err("Please choose a valid QR image filename.", 400, error_code="INVALID_FILENAME",
                       next_action="Rename the image file with standard letters or numbers.",
                       diagnostics_id=diag_id)
        qr_max_bytes = QR_MAX_UPLOAD_MB * 1024 * 1024
        image_bytes = f.read(qr_max_bytes + 1)
        if not image_bytes:
            return err("The uploaded QR image is empty.", 400, error_code="EMPTY_QR_IMAGE",
                       next_action="Select a valid PNG, JPG, or WEBP image containing a QR code.",
                       diagnostics_id=diag_id)
        if len(image_bytes) > qr_max_bytes:
            return err(f"QR image is too large. The limit is {QR_MAX_UPLOAD_MB} MB.", 413, error_code="QR_IMAGE_TOO_LARGE",
                       next_action=f"Upload an image of {QR_MAX_UPLOAD_MB} MB or smaller, or crop closer to the QR code.",
                       diagnostics_id=diag_id)
        decoded = qr_analyzer.decode_qr_bytes(image_bytes)
        if not decoded["ok"]:
            status_code = 503 if decoded["error_code"] == "QR_ENGINE_UNAVAILABLE" else 422
            return err(
                decoded["error_message"],
                status_code,
                error_code=decoded["error_code"],
                next_action=decoded["next_actions"][0] if decoded["next_actions"] else None,
                diagnostics_id=diag_id,
                extra={"next_actions": decoded["next_actions"], "codes": decoded.get("codes", [])},
            )
        raw_content = decoded["decoded_content"]
        decode_source = "image_upload"
        allow_external = request.form.get("allow_external_lookups", "").strip().lower() in ("1", "true", "yes", "on")
    else:
        data, body_err = _read_bounded_json(
            8 * 1024,
            "QR_PAYLOAD_TOO_LARGE",
            "NO_QR_INPUT",
            "Send a QR image file or decoded QR content.",
        )
        if body_err:
            return body_err
        if not isinstance(data.get("content"), str) or not data["content"].strip():
            return err(
                "Send a QR image file or decoded QR content.",
                400,
                error_code="NO_QR_INPUT",
                next_action="Upload a QR code image or scan one with your camera.",
                diagnostics_id=diag_id,
            )
        raw_content = data["content"].strip()[:2048]
        source = data.get("source")
        decode_source = source if source in ("browser_image", "browser_camera") else "camera_detector"
        allow_external = data.get("allow_external_lookups") is True

    classified = qr_analyzer.classify_qr_content(raw_content)
    qr_info = {
        "decoded_content": raw_content,
        "content_type": classified["content_type"],
        "content_label": classified["label"],
        "safe_display": classified["safe_display"],
        "is_url": classified["is_url"],
        "decode_source": decode_source,
        "code_count": 1,
    }

    if not classified["is_url"]:
        non_url_coverage = _coverage_summary([
            {
                "id": "qr_decoder",
                "name": "QR Decode & Content Classifier",
                "scope": "local",
                "status": "completed",
                "detail": f"Decoded QR content safely as '{classified['label']}' without opening or executing it.",
            },
            {
                "id": "url_pipeline",
                "name": "URL & Threat-Feed Checks",
                "scope": "local",
                "status": "not_run",
                "detail": "Not run because this QR code does not contain a web URL.",
            },
        ])
        next_actions = [
            "Inspect the decoded content above carefully before acting on it.",
            "Do not connect to unknown Wi-Fi networks or run unfamiliar URI schemes from QR codes.",
        ]
        if HOSTED_RUNTIME and not db.USE_POSTGRES:
            return jsonify({"scan_id": "NG-" + uuid.uuid4().hex[:10].upper(),
                            "status": "qr_non_url", "risk_level": "UNDETERMINED", "risk_score": None,
                            "target_name": classified["label"], "target_type": "QR",
                            "note": "Decoded content is not a web URL.", "indicators": [],
                            "coverage": non_url_coverage, "partial_result": True,
                            "next_actions": next_actions, "qr_info": qr_info, "history_saved": False})
        # Keep a minimal history row for signed-in users. QR payloads can hold
        # Wi-Fi passwords, contact details, or other secrets. Do not persist the
        # raw content or a content-derived hash of it.
        owner_key = str(session.get("user_id")) if session.get("user_id") is not None else "guest"
        saved = db.save(
            f"{owner_key}:qr-content:{uuid.uuid4().hex}", "QR", classified["label"],
            None, None, "qr_non_url", "UNDETERMINED", None,
            f"Decoded QR content is '{classified['label']}', not a web URL. It was not sent to the URL scanner.",
            [], session.get("user_id"), meta={
                "inconclusive_reason": "QR_NON_URL_CONTENT",
                "partial_result": True,
                "coverage": non_url_coverage,
                "next_actions": next_actions,
                "qr_info": {
                    "content_type": classified["content_type"],
                    "content_label": classified["label"],
                    "safe_display": "",
                    "is_url": False,
                    "decode_source": decode_source,
                    "code_count": 1,
                },
            },
        )
        payload = db.public(saved)
        # Return the decoded value for this response so it can be reviewed, but
        # future History responses contain only the redacted metadata above.
        payload["qr_info"] = qr_info
        payload["pipeline_steps"] = []
        return jsonify(payload)

    return run_url_pipeline(classified["safe_display"], session.get("user_id"),
                            qr_info=qr_info, allow_external_lookups=allow_external)


def valid_url_hostname(host):
    """Accept a well-formed DNS name or an IPv4 address, never a partial parse."""
    if not host or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        return False
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return False
    if not re.fullmatch(r"[A-Za-z]{2,63}", labels[-1]):
        return False
    return all(1 <= len(label) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
               for label in labels)

@app.get("/api/scans")
def scans():
    db.delete_rows_older_than(days=90)
    limit = max(1, min(request.args.get("limit", 30, type=int) or 30, 100))
    offset = max(0, request.args.get("offset", 0, type=int) or 0)
    rows = db.list_scans(session.get("user_id"), limit + 1, offset)
    return jsonify(scans=[db.public(r) for r in rows[:limit]], has_more=len(rows) > limit)

@app.delete("/api/scans")
def delete_scans():
    user_id = session.get("user_id")
    if user_id is None:
        return err("Please log in to keep history.", 401)
    deleted = db.delete_user_scans(user_id)
    return jsonify(message="Your scan history was deleted.", deleted=deleted)

@app.get("/api/scans/<scan_id>")
def one_scan(scan_id):
    row = db.get_scan(scan_id, session.get("user_id"))
    return jsonify(db.public(row)) if row else err("Scan not found.", 404, error_code="SCAN_NOT_FOUND")


@app.post("/api/feedback")
def submit_feedback():
    if DISABLE_COMPLAINTS_STORAGE or PERSISTENCE_MODE == "none":
        return err("Feedback persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(8 * 1024, "FEEDBACK_TOO_LARGE", "INVALID_FEEDBACK", "Invalid feedback payload.")
    if body_err is not None:
        return body_err
    category_raw, ok_cat = _opt_str(data, "category")
    scan_id_raw, ok_scan = _opt_str(data, "scan_id")
    target_raw, ok_target = _opt_str(data, "target_type")
    comment_raw, ok_comment = _opt_str(data, "comment")
    if not (ok_cat and ok_scan and ok_target and ok_comment) or any(
        "\x00" in v for v in (category_raw, scan_id_raw, target_raw, comment_raw)
    ):
        return err("Feedback fields must be plain text.", 400, error_code="INVALID_FEEDBACK")
    category = category_raw.lower()
    if category not in db.FEEDBACK_CATEGORIES:
        return err("Choose a valid feedback category.", 400, error_code="INVALID_FEEDBACK_CATEGORY",
                   next_action=f"Use one of: {', '.join(db.FEEDBACK_CATEGORIES)}.")
    if len(comment_raw) > 1000:
        return err("Feedback note must be 1000 characters or fewer.", 400, error_code="INVALID_FEEDBACK")
    if _contains_sensitive_secret(comment_raw):
        return err("Do not include OTPs, passwords, PINs, CVVs, or card details in feedback.", 400,
                   error_code="FEEDBACK_SENSITIVE_DATA_BLOCKED")
    db.delete_feedback_older_than(days=FEEDBACK_RETENTION_DAYS)
    scan_id = scan_id_raw[:64] or None
    target_type = target_raw.upper()[:16] or None
    feedback_id = db.add_feedback(scan_id, target_type, category, comment_raw, session.get("user_id"))
    return jsonify(
        message="Thank you. Your feedback was recorded for quality review and does not automatically alter scan verdicts.",
        feedback_id=feedback_id,
    ), 201


@app.get("/api/feedback/summary")
def get_feedback_summary():
    if DISABLE_COMPLAINTS_STORAGE or PERSISTENCE_MODE == "none":
        return err("Feedback metrics are disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    db.delete_feedback_older_than(days=FEEDBACK_RETENTION_DAYS)
    return jsonify(db.feedback_summary())

def warn_stale_blocklist():
    status = url_analyzer.blocklist_status()
    if not status["loaded"] or status["age_days"] is None or status["age_days"] > 7:
        print("WARNING: Threat list is stale/missing - run feeds/update_feeds.py", flush=True)


if __name__ == "__main__":
    if len(_secret_from_env) < 32:
        print("WARNING: SECRET_KEY is unset or under 32 characters; using an ephemeral random key for this process.", flush=True)
    warn_stale_blocklist()
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    if DEBUG_ENABLED:
        app.run(host=host, port=port, debug=True, threaded=True)
    else:
        from waitress import serve
        serve(app, host=host, port=port)
