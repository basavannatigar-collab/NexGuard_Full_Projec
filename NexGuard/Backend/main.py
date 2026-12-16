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
       - ClamAV     : known-malware signatures (fast "clamd" daemon mode).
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
  - Self-tests (test_backend.py, test_extra.py, test_improvements.py)

TECHNOLOGIES
  Python 3.12, Flask, Waitress, SQLite, ClamAV, YARA (yara-python),
  Androguard, OpenCV, Pillow, HTML / CSS / JavaScript.

LIMITATIONS
  No scan can prove that something is 100% safe; a result shows only what
  completed checks found. Detection depends on up-to-date ClamAV signatures,
  YARA rules, and threat lists. Academic prototype, not a full antivirus.

FUTURE SCOPE
  Isolated container worker + object storage for public file scanning,
  automated threat-feed/ClamAV refresh scheduling, and durable cloud Postgres.

RUN :  python main.py   ->  http://127.0.0.1:8000   (health: /api/health)
=====================================================================
"""
import hashlib, hmac, ipaddress, json, os, re, secrets, smtplib, threading, time, uuid
import socket
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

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
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from flask.sessions import SecureCookieSessionInterface
import db
from risk_engine import build_why_breakdown, compute_risk
from analyzers import apk_analyzer, clam_scan, qr_analyzer, url_analyzer, yara_scan
from analyzers.file_analyzer import analyze_file, get_sha256
from analyzers.url_analyzer import analyze_url

def mail_status():
    user = os.environ.get("SMTP_USER", "").strip()
    masked = (user[:1] + "***@" + user.split("@", 1)[1]) if "@" in user else None
    try: port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError: port = 587
    return {"configured": bool(user and os.environ.get("SMTP_APP", "").strip()), "user": masked,
            "port": port, "from_name": os.environ.get("MAIL_FROM_NAME", "NexGuard"),
            "dev_otp_enabled": os.environ.get("MAIL_DEV_OTP", "") == "1"}
TMP_DIR = os.path.join(BASE, "uploads_tmp")
os.makedirs(TMP_DIR, exist_ok=True)
for _tmp_entry in os.scandir(TMP_DIR):
    if _tmp_entry.is_file():
        try:
            os.remove(_tmp_entry.path)
        except OSError:
            pass
MAX_MB = max(0, min(int(os.environ.get("NEXGUARD_MAX_UPLOAD_MB", "700")), 700))
HOSTED_DISABLE_UPLOADS = os.environ.get("NEXGUARD_DISABLE_BINARY_UPLOADS", "").strip().lower() in ("1", "true", "yes", "on")
PERSISTENCE_MODE = os.environ.get("NEXGUARD_PERSISTENCE_MODE", "sqlite_local").strip().lower() or "sqlite_local"
DISABLE_COMPLAINTS_STORAGE = os.environ.get("NEXGUARD_DISABLE_COMPLAINTS_STORAGE", "").strip().lower() in ("1", "true", "yes", "on") or PERSISTENCE_MODE == "none"
DEPLOYMENT_MODE = os.environ.get("NEXGUARD_DEPLOYMENT_MODE", "local_backend").strip() or "local_backend"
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
    SESSION_COOKIE_SECURE=_secure_cookie,
)
_trust_proxy_hops = max(0, min(int(os.environ.get("NEXGUARD_TRUST_PROXY", "0") or 0), 4))
if _trust_proxy_hops > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_trust_proxy_hops, x_proto=_trust_proxy_hops, x_host=_trust_proxy_hops)

class RequestAwareSessionInterface(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        # HTTPS is detected directly; set SESSION_COOKIE_SECURE=true behind a TLS-terminating proxy.
        return bool(super().get_cookie_secure(app) or request.is_secure)

app.session_interface = RequestAwareSessionInterface()
app.config["MAX_CONTENT_LENGTH"] = max(16, MAX_MB) * 1024 * 1024  # Flask rejects oversized uploads itself (HTTP 413)
scan_lock = threading.Lock()                                  # only ONE file/APK scan at a time
RATE_WINDOW_SECONDS = 60
SCAN_LIMIT_PER_MINUTE = 30
AUTH_LIMIT_PER_MINUTE = 5
COMPLAINT_RETENTION_DAYS = max(1, min(int(os.environ.get("NEXGUARD_COMPLAINT_RETENTION_DAYS", "90")), 365))
DEBUG_ENABLED = os.environ.get("DEBUG", "").strip().lower() in ("1", "true", "yes", "on")
MAIL_STATUS = mail_status()
if not _secret_from_env:
    app.logger.warning("SECRET_KEY is not set; using an ephemeral key (sessions reset on restart).")
if DEBUG_ENABLED or MAIL_STATUS["dev_otp_enabled"]:
    app.logger.warning("Development OTP exposure is enabled (DEBUG or MAIL_DEV_OTP); disable before public deployment.")
app.logger.warning("Mail: OFF — reset codes will be saved but not emailed. Create Backend/.env with SMTP_USER and SMTP_APP (Gmail App Password)." if not MAIL_STATUS["configured"] else f"Mail: READY ({MAIL_STATUS['user']} via smtp.gmail.com:{MAIL_STATUS['port']})")
db.init_db()
db.delete_rows_older_than(days=90)
db.delete_complaints_older_than(days=COMPLAINT_RETENTION_DAYS)
db.delete_support_older_than(days=COMPLAINT_RETENTION_DAYS)

# ---------- website: the same server shows the NexGuard pages (open http://127.0.0.1:8000) ----------
@app.get("/")
def home():
    return send_from_directory(WEB_DIR, "index.html")

def backend_capabilities():
    uploads_enabled = not HOSTED_DISABLE_UPLOADS and MAX_MB > 0
    complaints_enabled = not DISABLE_COMPLAINTS_STORAGE
    return {
        "mode": DEPLOYMENT_MODE,
        "apiConfigured": True,
        "fileScan": uploads_enabled,
        "apkScan": uploads_enabled,
        "urlScan": True,
        "qrScan": True,
        "qrImageUpload": uploads_enabled,
        "accounts": complaints_enabled,
        "complaintsSubmit": complaints_enabled,
        "complaintsLocalDraft": True,
        "support": complaints_enabled,
        "feedback": complaints_enabled,
        "maxUploadMb": MAX_MB if uploads_enabled else 0,
        "persistence": "none" if DISABLE_COMPLAINTS_STORAGE else PERSISTENCE_MODE,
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
_raw_allowed_origin = os.environ.get("ALLOWED_ORIGIN", "").strip().rstrip("/")
ALLOWED_ORIGIN = _raw_allowed_origin if _raw_allowed_origin.startswith(("http://", "https://")) else ""

@app.after_request
def add_cors(resp):
    origin = request.headers.get("Origin")
    if origin and ALLOWED_ORIGIN and origin.rstrip("/") == ALLOWED_ORIGIN:
        resp.headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers.add("Vary", "Origin")
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Token"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
    if request.path.startswith(("/api/complaints", "/api/admin", "/api/scans", "/api/me", "/api/login", "/api/register", "/api/auth/")):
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
    if endpoint in ("scan_file", "scan_apk", "scan_url", "scan_qr"):
        if rate_limit_exceeded("scan", request.remote_addr or "unknown", SCAN_LIMIT_PER_MINUTE):
            return err("Too many scans. Please try again in a minute.", 429,
                       error_code="RATE_LIMITED",
                       next_action="Wait 60 seconds before starting another scan.")
    elif endpoint in ("register", "login", "forgot_password", "verify_reset_code", "reset_password"):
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
    elif endpoint in ("admin_list_complaints", "admin_update_complaint", "admin_list_support"):
        if rate_limit_exceeded("complaint_admin", request.remote_addr or "unknown", 60):
            return err("Too many staff requests. Please try again shortly.", 429,
                       error_code="ADMIN_RATE_LIMITED")

@app.errorhandler(HTTPException)
def http_error(e):
    msg = {400: "Invalid request.", 413: f"This file is too large. The limit is {MAX_MB} MB.", 429: "Too many requests. Please try again shortly."}.get(e.code, "Request could not be completed.")
    return err(msg, e.code, error_code=f"HTTP_{e.code}")

@app.errorhandler(Exception)
def crash(e):
    diag_id = new_diagnostics_id()
    app.logger.exception("[%s] Unhandled exception: %s", diag_id, e)
    return err("Internal server error.", 500, error_code="INTERNAL_SERVER_ERROR",
               next_action="Try again shortly. Share the diagnostics ID with support if this persists.",
               diagnostics_id=diag_id)

# ---------- account routes ----------
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
DUMMY_PASSWORD_HASH = generate_password_hash("not-a-real-user-password")
RESET_MESSAGE = "If that email exists, a code has been sent"
RESET_CODE_ERROR = "That code is invalid or expired. Request a new code and try again."

def password_reset_email(recipient, otp):
    """Send the reset code without holding up the request."""
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_app = os.environ.get("SMTP_APP", "").strip()
    if not smtp_user or not smtp_app: return
    try:
        message = EmailMessage()
        message["Subject"] = "Your NexGuard password reset code"
        message["From"] = smtp_user
        message["To"] = recipient
        message.set_content(f"Your NexGuard password reset code is {otp}. It expires in 10 minutes.")
        with smtplib.SMTP("smtp.gmail.com", int(os.environ.get("SMTP_PORT", "587")), timeout=15) as server:
            server.starttls()
            server.login(smtp_user, smtp_app)
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        app.logger.warning("Mail: Gmail rejected the login. Use a 16-character App Password, not the normal password.")
    except (socket.timeout, TimeoutError, OSError):
        app.logger.warning("Mail: connection to smtp.gmail.com:%s timed out. Check firewall or antivirus.", MAIL_STATUS["port"])
    except smtplib.SMTPException:
        app.logger.warning("Mail: SMTP could not send the reset message. Check Gmail SMTP settings.")

@app.post("/api/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    email = str(data.get("email", "")).strip().lower()[:254]
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    user = db.get_user(email) if EMAIL_RE.fullmatch(email) else None
    otp = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="seconds")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    allowed = db.create_password_reset_request(email_key, user["id"] if user else None,
                                               otp_hash if user else hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
                                               expires_at)
    if allowed and user:
        smtp_user = os.environ.get("SMTP_USER", "").strip()
        smtp_app = os.environ.get("SMTP_APP", "").strip()
        if MAIL_STATUS["configured"]:
            threading.Thread(target=password_reset_email, args=(email, otp), daemon=True).start()
    response = {"message": RESET_MESSAGE}
    if (DEBUG_ENABLED or MAIL_STATUS["dev_otp_enabled"]) and allowed and user:
        response["dev_otp"] = otp
    return jsonify(response)

@app.post("/api/verify-reset-code")
def verify_reset_code():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    email = str(data.get("email", "")).strip().lower()[:254]
    otp = str(data.get("otp", "")).strip()
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"\d{6}", otp):
        return err(RESET_CODE_ERROR, 400)
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    if rate_limit_exceeded("reset_email", email_key, 5, window_seconds=600):
        return err("Too many code attempts for this email. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    if not db.verify_password_reset(email, email_key, otp_hash):
        return err(RESET_CODE_ERROR, 400)
    return jsonify(message="Code verified.")

@app.post("/api/reset-password")
def reset_password():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    email = str(data.get("email", "")).strip().lower()[:254]
    otp = str(data.get("otp", "")).strip()
    password = data.get("new_password", "")
    if not isinstance(password, str) or len(password) < 8 or len(password) > 256:
        return err("Your new password must be between 8 and 256 characters.", 400)
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"\d{6}", otp):
        return err(RESET_CODE_ERROR, 400)
    email_key = hashlib.sha256(email.encode("utf-8")).hexdigest()
    if rate_limit_exceeded("reset_email", email_key, 5, window_seconds=600):
        return err("Too many code attempts for this email. Request a new code later.", 429, error_code="AUTH_RATE_LIMITED")
    otp_hash = hashlib.sha256(otp.encode("ascii")).hexdigest()
    if not db.reset_password(email, email_key, otp_hash, generate_password_hash(password)):
        return err(RESET_CODE_ERROR, 400)
    session.clear()
    return jsonify(message="Password updated. Please log in.")

@app.post("/api/register")
@app.post("/api/auth/register")
def register():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    if not isinstance(password, str) or not EMAIL_RE.fullmatch(email) or len(email) > 254 or len(password) < 8 or len(password) > 256:
        return err("Enter a valid email and a password between 8 and 256 characters.", 400)
    if not db.create_user(email, generate_password_hash(password)):
        return err("An account with this email already exists. Please sign in.", 409)
    return jsonify(message="Registration successful.", email=email), 201

@app.post("/api/login")
@app.post("/api/auth/login")
def login():
    if PERSISTENCE_MODE == "none":
        return err("Account persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    bounded_pw = isinstance(password, str) and len(password) <= 256
    user = db.get_user(email) if bounded_pw and email else None
    password_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    valid = bounded_pw and check_password_hash(password_hash, password)
    if not user or not valid:
        return err("Wrong email or password", 401)
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    return jsonify(message="Login successful.", email=user["email"])

@app.post("/api/support")
def support():
    if DISABLE_COMPLAINTS_STORAGE:
        return err("Support message persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data, body_err = _read_bounded_json(16 * 1024, "SUPPORT_TOO_LARGE", "INVALID_SUPPORT", "Invalid support request.")
    if body_err is not None:
        return body_err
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
    message_id = db.add_support_message(name, email, topic, message)
    return jsonify(message="Your support request was saved.", message_id=message_id), 201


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
    user_id = session.get("user_id")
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
    return jsonify(message="Your private draft record was saved. Save the tracking code; it is shown only once.",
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
    return bool(len(expected) >= 16 and supplied and hmac.compare_digest(expected, supplied))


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
    denied = _require_admin("list_support")
    if denied is not None:
        return denied
    limit = max(1, min(request.args.get("limit", 50, type=int), 100))
    rows = db.list_support_messages(limit)
    db.log_admin_action("list_support", "support_messages", _admin_actor(), f"returned {len(rows)} rows")
    return jsonify(messages=[
        {"id": r["id"], "name": r["name"], "email": r["email"], "topic": r["topic"],
         "message": r["message"], "created_at": r["created_at"]}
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
    return jsonify(user={"id": user["id"], "email": user["email"]})

# ---------- decision logic ----------
FILE_CACHE_HOURS = int(os.environ.get("FILE_CACHE_HOURS", "168"))   # re-scan same file after 7 days (new signatures)
URL_CACHE_HOURS = int(os.environ.get("URL_CACHE_HOURS", "24"))      # link reputation changes fast
BAD_TYPES = ("clamav_detection", "known_bad_url")


def _coverage_summary(engines):
    completed = sum(1 for e in engines if e["status"] in ("completed", "warning_found"))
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
    if age_status == "completed" and src.get("domain_age_hit"):
        age_status = "warning_found"
    heuristics_hit = any(i.get("type") == "suspicious_url" and i.get("source") != "RDAP Domain Registration" for i in indicators)
    age_days = src.get("domain_age_days")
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
            "detail": {
                "warning_found": "Google Safe Browsing reported a threat match.",
                "completed": "Checked Google Safe Browsing API with no match.",
                "timed_out": "Google Safe Browsing request timed out.",
                "failed": "Google Safe Browsing request failed.",
                "not_run": "Configured, but the user did not consent to share this URL with Google.",
            }.get(gsb_status, "Google Safe Browsing API key is not configured."),
        },
        {
            "id": "phishtank",
            "name": "PhishTank",
            "scope": "external",
            "status": phishtank_status,
            "detail": {
                "warning_found": "PhishTank marked this URL as verified phishing.",
                "completed": "Checked the PhishTank URL reputation API with no match.",
                "timed_out": "PhishTank lookup timed out.",
                "failed": "PhishTank lookup failed or rate-limited.",
                "not_run": "Configured, but the user did not consent to share this URL with PhishTank.",
            }.get(phishtank_status, "PhishTank API key is not configured."),
        },
        {
            "id": "domain_age",
            "name": "Domain Age / RDAP",
            "scope": "external",
            "status": age_status,
            "detail": {
                "warning_found": f"Registered {age_days} day(s) ago (newly created domain).",
                "completed": f"Domain registered {age_days} day(s) ago via RDAP.",
                "not_run": "Not run unless the user opts in to external lookups.",
                "timed_out": "RDAP domain-age lookup timed out.",
                "failed": "RDAP domain-age lookup failed.",
            }.get(age_status, "Domain-age lookup unavailable or not applicable to raw IP addresses."),
        },
    ]
    return _coverage_summary(engines)


def _inconclusive_details(kind, errors, engines, url_result=None):
    timed_out = [e["name"] for e in engines if e["status"] == "timed_out"]
    unavailable = [e["name"] for e in engines if e["status"] == "unavailable"]
    failed = [e["name"] for e in engines if e["status"] == "failed"]

    if kind == "URL":
        src = (url_result or {}).get("source_statuses", {})
        if src.get("safe_browsing") == "timed_out" and src.get("blocklist") != "completed":
            return (
                "ENGINE_TIMEOUT",
                "Google Safe Browsing timed out and the local threat feed is unavailable.",
                [
                    "Run feeds/update_feeds.py to enable fast offline threat-feed checks.",
                    "Try scanning the link again in a few moments.",
                    "Do not open or enter credentials on this link until a threat feed completes.",
                ],
            )
        missing = []
        sources = url_analyzer.sources()
        if not sources["blocklist"]:
            missing.append("threat list (run feeds/update_feeds.py)")
        if not sources["safe_browsing"]:
            missing.append("Google Safe Browsing API key")
        if not sources.get("phishtank"):
            missing.append("PhishTank API key")
        note = "Missing: " + (" and ".join(missing) if missing else "a successful URL reputation check") + "."
        return (
            "MISSING_THREAT_FEED",
            note,
            [
                "Run Backend/feeds/update_feeds.py to download the local phishing and malware blocklist.",
                "Optionally configure GSB_API_KEY for Google Safe Browsing lookups.",
                "Do not visit or trust this URL based on heuristic checks alone.",
            ],
        )

    if timed_out:
        return (
            "ENGINE_TIMEOUT",
            f"Timed out: {', '.join(timed_out)} did not finish in time.",
            [
                "Retry the scan; if using clamscan.exe, start clamd for sub-second scans.",
                "Do not open or execute this file until the timed-out engine completes.",
            ],
        )
    if failed or errors:
        return (
            "SCAN_ENGINE_ERROR",
            f"Engine error in {', '.join(failed) if failed else 'scanner'}. Please try again.",
            [
                "Verify ClamAV (clamd/clamscan) and YARA rules are healthy on /api/health.",
                "Treat the file as untrusted until a clean, complete scan finishes.",
            ],
        )
    return (
        "ENGINE_UNAVAILABLE",
        f"Missing: {', '.join(unavailable) if unavailable else 'ClamAV scan'}.",
        [
            "Start ClamAV (clamd) or install clamscan.exe so signature scanning can run.",
            "Do not open or install this item until a signature engine confirms the result.",
        ],
    )


def decide(indicators, errors, engine_ready, kind, engines=None, url_result=None):
    """engine_ready = a REAL engine (ClamAV for files, a blocklist/Safe Browsing for links) finished its check."""
    risk = compute_risk(indicators)
    engines = engines or []
    partial = any(e["status"] not in ("completed", "warning_found") for e in engines)
    if any(i["type"] in BAD_TYPES for i in indicators):
        next_actions = [
            "Do not open, install, or visit this item.",
            "Delete or quarantine it and warn anyone who sent it if they may be compromised.",
        ]
        return "threat_detected", risk["level"], risk["score"], None, None, next_actions
    if engine_ready:
        if partial:
            unavailable = [e["name"] for e in engines if e["status"] not in ("completed", "warning_found")]
            note = f"Partial scan: {', '.join(unavailable)} did not run. 'No threat detected' does not prove this item is safe."
            next_actions = [
                "Review the scan coverage panel to see which checks were skipped or unavailable.",
                "Treat unknown items cautiously; no single check guarantees safety.",
            ]
        else:
            note = None
            next_actions = [
                "Open items only from trusted sources and keep local antivirus active.",
            ]
        return "no_detection", risk["level"], risk["score"], note, None, next_actions
    if indicators and kind != "URL":
        reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
        return "warnings_found", risk["level"], risk["score"], f"Warning signs found ({note}) Do not treat this item as safe.", reason, next_actions
    if indicators and kind == "URL":
        reason, note, next_actions = _inconclusive_details(kind, errors, engines, url_result)
        return "inconclusive", risk["level"], risk["score"], f"Warning signs found, but reputation feeds did not run ({note})", reason, next_actions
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
        clam = {"indicators": [], "error": None, "ran": False, "engine_status": "not_run"}
        yar = {"indicators": [], "error": None, "ran": False, "engine_status": "not_run"}
        if kind == "APK":
            apk_part = {"indicators": [], "metadata": None, "error": None, "engine_status": "not_run"}
    else:
        with ThreadPoolExecutor(max_workers=3 if kind == "APK" else 2) as ex:
            f_clam = ex.submit(clam_scan.clam_scan, path)
            f_yara = ex.submit(yara_scan.yara_scan, path)
            f_apk = ex.submit(apk_analyzer.apk_analyze, path) if kind == "APK" else None
            clam, yar = f_clam.result(), f_yara.result()
            if f_apk is not None:
                try:
                    apk_part = f_apk.result(timeout=60)
                except FuturesTimeoutError:
                    apk_part = {"indicators": [], "metadata": None, "error": "APK analysis timed out.", "engine_status": "timed_out"}
                parts.append(apk_part)
    parts += [clam, yar]
    indicators = [i for p in parts for i in p.get("indicators", [])]
    errors = [p["error"] for p in parts if p.get("error")]

    file_struct_warn = any(i.get("type") == "extension_mismatch" for i in file_part.get("indicators", []))
    clam_status = "warning_found" if clam.get("indicators") else clam.get("engine_status", "completed" if clam.get("ran") else "unavailable")
    yara_status = "warning_found" if yar.get("indicators") else yar.get("engine_status", "completed" if yar.get("ran") else "unavailable")

    engines = [
        {
            "id": "file_structure",
            "name": "File Structure & Hash",
            "scope": "local",
            "status": "warning_found" if file_struct_warn else "completed",
            "detail": "Flagged extension mismatch or disguised file header." if file_struct_warn
            else "Checked SHA-256 fingerprint, magic bytes, and double extensions.",
        },
        {
            "id": "clamav",
            "name": "ClamAV Signatures",
            "scope": "local",
            "status": clam_status,
            "detail": clam.get("error") or (
                "Skipped because bounded archive safety limits were exceeded." if clam_status == "not_run"
                else ("ClamAV matched a known malware signature." if clam_status == "warning_found"
                      else ("Scanned against ClamAV malware signatures." if clam.get("ran")
                            else "ClamAV (clamd / clamscan) is not running or not installed."))
            ),
        },
        {
            "id": "yara",
            "name": "YARA Pattern Rules",
            "scope": "local",
            "status": yara_status,
            "detail": yar.get("error") or (
                "Skipped because bounded archive safety limits were exceeded." if yara_status == "not_run"
                else ("Matched custom YARA pattern rule(s)." if yara_status == "warning_found"
                      else ("Checked custom YARA pattern rules." if yar.get("ran")
                            else "YARA rules are unavailable."))
            ),
        },
    ]
    if archive_info.get("status", "not_applicable") != "not_applicable":
        engines.append({
            "id": "archive_inspection",
            "name": "Bounded Archive Inspection",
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
        elif not apk_analyzer.AVAILABLE:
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
            "name": "APK Manifest, Cert & Permissions",
            "scope": "local",
            "status": apk_status,
            "detail": (apk_part or {}).get("error") or (
                "Skipped because bounded archive safety limits were exceeded." if apk_status == "not_run"
                else ("Flagged sensitive permissions, debug settings, debug certificate, or exported providers." if apk_status == "warning_found"
                      else ("Read package metadata, signing cert fingerprint, exported components, and permissions statically. Does not prove app authenticity." if apk_status == "completed"
                            else "Androguard is unavailable."))
            ),
        })
    return indicators, errors, bool(clam.get("ran")), engines, (apk_part or {}).get("metadata") if kind == "APK" else None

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
    if row["status"] == "warnings_found" and row["target_type"] in ("FILE", "APK") and clam_scan.status()["mode"] != "off":
        try:
            meta = json.loads(row["meta_json"] or "{}") if "meta_json" in row.keys() else {}
            clam_eng = next((e for e in meta.get("coverage", {}).get("engines", []) if e.get("id") == "clamav"), None)
            if clam_eng and clam_eng.get("status") not in ("completed", "warning_found"):
                return None, True    # ClamAV is now available; upgrade partial warning scan
        except Exception:
            pass
    return row, True

# ---------- routes ----------
@app.get("/api/health")
def health():
    cs = clam_scan.status()
    return jsonify(status="ok",
                   capabilities=backend_capabilities(),
                   engines={"clamav": cs["mode"] != "off", "yara": yara_scan.AVAILABLE,
                            "apk_permissions": apk_analyzer.AVAILABLE, "qr_decoder": qr_analyzer.AVAILABLE},
                   mail={"configured": MAIL_STATUS["configured"], "user": MAIL_STATUS["user"], "host": "smtp.gmail.com", "port": MAIL_STATUS["port"]},
                   details={"clamav_mode": cs["mode"], "yara_error": None if yara_scan.AVAILABLE else "YARA rules are unavailable.",
                            "url_sources": url_analyzer.sources()})

def scan_upload(kind):
    if HOSTED_DISABLE_UPLOADS:
        return err(
            "Binary file and APK uploads are disabled in this hosted deployment.",
            403,
            error_code="BINARY_UPLOADS_DISABLED",
            next_action=f"Run NexGuard locally on your computer (start_nexguard.bat) to scan files or APKs up to {MAX_MB} MB with ClamAV and YARA.",
        )
    f = request.files.get("file")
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
        if file_size > MAX_MB * 1024 * 1024:
            return err(f"This file is too large. The limit is {MAX_MB} MB.", 413, error_code="FILE_TOO_LARGE",
                       next_action=f"Choose a file smaller than {MAX_MB} MB.")
        sha = get_sha256(path)
        user_id = session.get("user_id")
        owner_key = str(user_id) if user_id is not None else "guest"
        key = f"{owner_key}:f:{kind}:{ext}:{sha}"              # separate cache entries per account
        row, exists = fresh_row(key, FILE_CACHE_HOURS, user_id)
        if row:                                                # same fingerprint seen recently: do NOT scan again
            db.touch(key, user_id)
            return jsonify(db.public(db.find(key, user_id), already=True))
        diag_id = new_diagnostics_id()
        indicators, errors, ready, engines, apk_info = run_engines(path, name, sha, kind)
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
        }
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
            os.remove(path)                                    # the uploaded file is always deleted

@app.post("/api/scan/file")
def scan_file():
    return scan_upload("FILE")

@app.post("/api/scan/apk")
def scan_apk():
    return scan_upload("APK")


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


def run_url_pipeline(raw_url, user_id=None, qr_info=None, allow_external_lookups=False):
    """Shared URL detection pipeline used by both /api/scan/url and QR->URL scans. Never visits the URL."""
    url, host, normal, error_resp = _validate_and_normalize_url(raw_url)
    if error_resp is not None:
        return error_resp

    owner_key = str(user_id) if user_id is not None else "guest"
    key = owner_key + ":u:" + hashlib.sha256(normal.encode()).hexdigest() + (":external" if allow_external_lookups else ":local")
    blocklist = url_analyzer.blocklist_status()
    row, exists = fresh_row(key, URL_CACHE_HOURS, user_id, blocklist["mtime"])
    if row:
        db.touch(key, user_id)
        payload = db.public(db.find(key, user_id), already=True)
        if qr_info is not None:
            _with_qr_coverage(payload, qr_info)
        return jsonify(payload)

    diag_id = new_diagnostics_id()
    r = analyze_url(url, allow_external_lookups=allow_external_lookups)  # the link is NEVER visited
    errors = [r["error"]] if r["error"] else []
    coverage = _url_coverage(r)
    status, level, score, note, reason, next_actions = decide(
        r["indicators"], errors, r.get("ran", False), "URL", engines=coverage["engines"], url_result=r
    )
    risk = compute_risk(r["indicators"])
    why_breakdown = build_why_breakdown(r["indicators"], risk)

    pipeline_steps = list(r.get("pipeline_steps", []))
    model_status = "warning_found" if risk["score"] > 30 else "completed"
    pipeline_steps.append({
        "id": "model_prediction",
        "name": "Model prediction",
        "status": model_status,
        "summary": f"Heuristic risk model scored {risk['score']}/100 ({risk['level']}).",
    })
    verdict_status = "warning_found" if status == "threat_detected" else (
        "unavailable" if status == "inconclusive" else "completed"
    )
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
    }

    if exists:
        row = db.update(key, host[:200], None, status, level, score, note, r["indicators"], user_id, meta=meta)
    else:
        row = db.save(key, "URL", host[:200], None, None, status, level, score, note, r["indicators"], user_id, meta=meta)
    payload = db.public(row)
    if qr_info is not None:
        _with_qr_coverage(payload, qr_info)
    return jsonify(payload)


@app.post("/api/scan/url")
def scan_url():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    return run_url_pipeline(data.get("url", ""), session.get("user_id"),
                            allow_external_lookups=data.get("allow_external_lookups") is True)


@app.post("/api/scan/qr")
def scan_qr():
    """Decode a QR code image (upload or camera frame) and, if it contains a URL, run the URL detection pipeline."""
    diag_id = new_diagnostics_id()
    f = request.files.get("file")
    if f and f.filename is not None:
        if HOSTED_DISABLE_UPLOADS:
            return err(
                "Binary QR image uploads are disabled in this hosted deployment.",
                403,
                error_code="BINARY_UPLOADS_DISABLED",
                next_action="Use camera QR detection or run NexGuard locally for QR image scanning.",
                diagnostics_id=diag_id,
            )
        image_bytes = f.read(15 * 1024 * 1024 + 1)
        if not image_bytes:
            return err("The uploaded QR image is empty.", 400, error_code="EMPTY_QR_IMAGE",
                       next_action="Select a valid PNG, JPG, or WEBP image containing a QR code.",
                       diagnostics_id=diag_id)
        if len(image_bytes) > 15 * 1024 * 1024:
            return err("QR image is too large. Keep QR images under 15 MB.", 413, error_code="QR_IMAGE_TOO_LARGE",
                       next_action="Upload a smaller image or crop closer to the QR code.",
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
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("content"), str) or not data["content"].strip():
            return err(
                "Send a QR image file or decoded QR content.",
                400,
                error_code="NO_QR_INPUT",
                next_action="Upload a QR code image or scan one with your camera.",
                diagnostics_id=diag_id,
            )
        raw_content = data["content"].strip()[:2048]
        decode_source = "camera_detector"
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
        return jsonify({
            "scan_id": None,
            "status": "qr_non_url",
            "risk_level": "UNDETERMINED",
            "risk_score": None,
            "target_name": classified["label"],
            "target_type": "QR",
            "note": f"Decoded QR content is '{classified['label']}', not a web URL. It was not sent to the URL scanner.",
            "inconclusive_reason": "QR_NON_URL_CONTENT",
            "partial_result": True,
            "coverage": non_url_coverage,
            "next_actions": [
                "Inspect the decoded content above carefully before acting on it.",
                "Do not connect to unknown Wi-Fi networks or run unfamiliar URI schemes from QR codes.",
            ],
            "qr_info": qr_info,
            "pipeline_steps": [],
            "indicators": [],
            "diagnostics_id": diag_id,
        })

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
    limit = max(1, min(request.args.get("limit", 100, type=int), 500))
    return jsonify(scans=[db.public(r) for r in db.list_scans(session.get("user_id"), limit)])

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
    if PERSISTENCE_MODE == "none":
        return err("Feedback persistence is disabled in this environment.", 503, error_code="PERSISTENCE_UNAVAILABLE")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return err("Invalid feedback payload.", 400, error_code="INVALID_FEEDBACK")
    category = str(data.get("category", "")).strip().lower()
    if category not in db.FEEDBACK_CATEGORIES:
        return err("Choose a valid feedback category.", 400, error_code="INVALID_FEEDBACK_CATEGORY",
                   next_action=f"Use one of: {', '.join(db.FEEDBACK_CATEGORIES)}.")
    scan_id = str(data.get("scan_id", "")).strip()[:64] or None
    target_type = str(data.get("target_type", "")).strip().upper()[:16] or None
    comment = str(data.get("comment", "")).strip()[:1000]
    feedback_id = db.add_feedback(scan_id, target_type, category, comment, session.get("user_id"))
    return jsonify(
        message="Thank you. Your feedback was recorded for quality review and does not automatically alter scan verdicts.",
        feedback_id=feedback_id,
    ), 201


@app.get("/api/feedback/summary")
def get_feedback_summary():
    limit = max(1, min(request.args.get("limit", 20, type=int), 100))
    return jsonify(db.feedback_summary(limit=limit))

def warn_stale_blocklist():
    status = url_analyzer.blocklist_status()
    if not status["loaded"] or status["age_days"] is None or status["age_days"] > 7:
        print("WARNING: Threat list is stale/missing - run feeds/update_feeds.py", flush=True)


if __name__ == "__main__":
    warn_stale_blocklist()
    host = os.environ.get("HOST", "127.0.0.1")
    if os.environ.get("DEBUG"):
        app.run(host=host, port=8000, debug=True, threaded=True)
    else:
        from waitress import serve
        serve(app, host=host, port=8000)
