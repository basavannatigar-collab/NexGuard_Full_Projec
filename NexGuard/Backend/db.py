"""SQLite storage for users and scans. Queries use ? placeholders."""
import hmac, json, os, sqlite3, time, uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone

DB_PATH = os.environ.get("NEXGUARD_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nexguard.db"))

def _conn():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c

def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def init_db():
    with closing(_conn()) as c, c:
        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id),
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            email_key TEXT NOT NULL,
            requested_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL UNIQUE,
            item_key TEXT NOT NULL UNIQUE,      -- owner-scoped fingerprint for a file or URL
            target_type TEXT NOT NULL,          -- FILE / APK / URL
            target_name TEXT NOT NULL,
            size_bytes INTEGER,
            sha256 TEXT,
            status TEXT NOT NULL,               -- threat_detected / no_detection / inconclusive / scan_error
            risk_level TEXT NOT NULL,           -- LOW / MEDIUM / HIGH / CRITICAL / UNDETERMINED
            risk_score INTEGER,
            note TEXT,
            indicators_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            times_submitted INTEGER NOT NULL DEFAULT 1,
            user_id INTEGER REFERENCES users(id))""")
        columns = {row[1] for row in c.execute("PRAGMA table_info(scans)")}
        if "user_id" not in columns:
            c.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER REFERENCES users(id)")
        if "meta_json" not in columns:
            c.execute("ALTER TABLE scans ADD COLUMN meta_json TEXT")
        c.execute("""CREATE TABLE IF NOT EXISTS support_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            topic TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            feedback_id TEXT NOT NULL UNIQUE,
            scan_id TEXT,
            target_type TEXT,
            category TEXT NOT NULL,
            comment TEXT,
            user_id INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS complaints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_ref TEXT NOT NULL UNIQUE,
            tracking_token_hash TEXT NOT NULL,
            category TEXT NOT NULL,
            incident_date TEXT,
            suspect_identifier TEXT NOT NULL,
            description TEXT NOT NULL,
            loss_amount TEXT,
            evidence_notes TEXT,
            contact_email TEXT,
            status TEXT NOT NULL DEFAULT 'received',
            status_note TEXT,
            user_id INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        complaint_cols = {row[1] for row in c.execute("PRAGMA table_info(complaints)")}
        if "scan_id" not in complaint_cols:
            c.execute("ALTER TABLE complaints ADD COLUMN scan_id TEXT")
        if "scan_facts_json" not in complaint_cols:
            c.execute("ALTER TABLE complaints ADD COLUMN scan_facts_json TEXT")
        if "draft_text" not in complaint_cols:
            c.execute("ALTER TABLE complaints ADD COLUMN draft_text TEXT")
        c.execute("CREATE INDEX IF NOT EXISTS complaints_created_at_idx ON complaints(created_at)")
        c.execute("""CREATE TABLE IF NOT EXISTS complaint_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id INTEGER NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
            status TEXT NOT NULL,
            note TEXT,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS admin_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            target_ref TEXT,
            actor TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS rate_limits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket TEXT NOT NULL,
            rl_key TEXT NOT NULL,
            ts REAL NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS rate_limits_lookup_idx ON rate_limits(bucket, rl_key, ts)")

def find(key, user_id=None):
    with closing(_conn()) as c:
        return c.execute("SELECT * FROM scans WHERE item_key = ? AND user_id IS ?", (key, user_id)).fetchone()

def touch(key, user_id=None):
    with closing(_conn()) as c, c:
        c.execute("UPDATE scans SET last_seen_at = ?, times_submitted = times_submitted + 1 WHERE item_key = ? AND user_id IS ?",
                  (_now(), key, user_id))

def update(key, name, size, status, risk_level, risk_score, note, indicators, user_id=None, meta=None):
    """Re-scan of an item that already has a row (old result was inconclusive/error/expired)."""
    with closing(_conn()) as c, c:
        c.execute("""UPDATE scans SET target_name=?, size_bytes=?, status=?, risk_level=?, risk_score=?, note=?,
                     indicators_json=?, meta_json=?, created_at=?, last_seen_at=?, times_submitted=times_submitted+1
                     WHERE item_key=? AND user_id IS ?""",
                  (name, size, status, risk_level, risk_score, note, json.dumps(indicators),
                   json.dumps(meta or {}), _now(), _now(), key, user_id))
    return find(key, user_id)

def save(key, target_type, name, size, sha256, status, risk_level, risk_score, note, indicators, user_id=None, meta=None):
    now = _now()
    try:
        with closing(_conn()) as c, c:
            c.execute("""INSERT INTO scans (scan_id, item_key, target_type, target_name, size_bytes, sha256, status,
                         risk_level, risk_score, note, indicators_json, meta_json, created_at, last_seen_at, user_id)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      ("NG-" + uuid.uuid4().hex[:10].upper(), key, target_type, name, size, sha256, status,
                       risk_level, risk_score, note, json.dumps(indicators), json.dumps(meta or {}), now, now, user_id))
    except sqlite3.IntegrityError:      # two identical items arrived at the same moment
        pass
    return find(key, user_id)

def list_scans(user_id, limit=100):
    if user_id is None:
        return []
    with closing(_conn()) as c:
        return c.execute("SELECT * FROM scans WHERE user_id = ? ORDER BY last_seen_at DESC, id DESC LIMIT ?",
                         (user_id, limit)).fetchall()

def get_scan(scan_id, user_id=None):
    if user_id is None:
        return None
    with closing(_conn()) as c:
        return c.execute("SELECT * FROM scans WHERE scan_id = ? AND user_id = ?", (scan_id, user_id)).fetchone()

def delete_user_scans(user_id):
    if user_id is None:
        return 0
    with closing(_conn()) as c, c:
        cursor = c.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        return cursor.rowcount

def delete_rows_older_than(days=90):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        cursor = c.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
        return cursor.rowcount

def public(row, already=False):
    """The JSON shape the frontend expects."""
    meta = {}
    if "meta_json" in row.keys() and row["meta_json"]:
        try:
            meta = json.loads(row["meta_json"]) or {}
        except ValueError:
            meta = {}
    out = {"scan_id": row["scan_id"], "status": row["status"], "risk_level": row["risk_level"],
           "risk_score": row["risk_score"], "note": row["note"], "target_name": row["target_name"],
           "target_type": row["target_type"], "size_bytes": row["size_bytes"], "sha256": row["sha256"],
           "scanned_at": row["created_at"], "last_seen_at": row["last_seen_at"],
           "times_submitted": row["times_submitted"], "indicators": json.loads(row["indicators_json"]),
           "already_scanned": already}
    for field in ("diagnostics_id", "inconclusive_reason", "next_actions", "partial_result",
                  "coverage", "pipeline_steps", "why_breakdown", "qr_info", "apk_info"):
        if field in meta:
            out[field] = meta[field]
    return out


def create_user(email, password_hash):
    """Create an account; returns False when the email already exists."""
    try:
        with closing(_conn()) as c, c:
            c.execute("INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
                      (email, password_hash, _now()))
        return True
    except sqlite3.IntegrityError:
        return False

def get_user(email):
    with closing(_conn()) as c:
        return c.execute("SELECT id, email, password_hash FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()

def get_user_by_id(user_id):
    with closing(_conn()) as c:
        return c.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()

def create_password_reset_request(email_key, user_id, otp_hash, expires_at):
    """Store a reset request and enforce its per-email hourly limit."""
    now = datetime.now(timezone.utc)
    requested_at = now.isoformat(timespec="seconds")
    cutoff = (now - timedelta(hours=1)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM password_resets WHERE requested_at < ?", (cutoff,))
        count = c.execute("SELECT COUNT(*) FROM password_resets WHERE email_key = ? AND requested_at >= ?",
                          (email_key, cutoff)).fetchone()[0]
        if count >= 3:
            return False
        c.execute("UPDATE password_resets SET used = 1 WHERE email_key = ? AND used = 0", (email_key,))
        c.execute("""INSERT INTO password_resets (user_id, otp_hash, expires_at, used, email_key, requested_at)
                     VALUES (?, ?, ?, ?, ?, ?)""",
                  (user_id, otp_hash, expires_at, int(user_id is None), email_key, requested_at))
        return True

def _valid_password_reset(c, email, email_key, otp_hash, now):
    return c.execute("""SELECT pr.id, pr.user_id FROM password_resets AS pr
                        JOIN users AS u ON u.id = pr.user_id
                        WHERE u.email = ? COLLATE NOCASE AND pr.email_key = ? AND pr.otp_hash = ?
                          AND pr.used = 0 AND pr.expires_at > ?
                        ORDER BY pr.id DESC LIMIT 1""", (email, email_key, otp_hash, now)).fetchone()

def verify_password_reset(email, email_key, otp_hash):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(_conn()) as c:
        return _valid_password_reset(c, email, email_key, otp_hash, now) is not None

def reset_password(email, email_key, otp_hash, password_hash):
    """Change the password and consume reset codes in one transaction."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        reset = _valid_password_reset(c, email, email_key, otp_hash, now)
        if not reset:
            return False
        c.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, reset["user_id"]))
        c.execute("UPDATE password_resets SET used = 1 WHERE email_key = ? AND used = 0", (email_key,))
        return True


def add_support_message(name, email, topic, message):
    with closing(_conn()) as c, c:
        cursor = c.execute("""INSERT INTO support_messages (name, email, topic, message, created_at)
                              VALUES (?, ?, ?, ?, ?)""",
                           (name, email, topic, message, _now()))
        return cursor.lastrowid


def list_support_messages(limit=50):
    with closing(_conn()) as c:
        return c.execute("""SELECT id, name, email, topic, message, created_at
                            FROM support_messages ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()


def delete_support_older_than(days=90):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM support_messages WHERE created_at < ?", (cutoff,)).rowcount


def log_admin_action(action, target_ref=None, actor="staff-token", detail=""):
    with closing(_conn()) as c, c:
        c.execute("""INSERT INTO admin_audit_logs (action, target_ref, actor, detail, created_at)
                     VALUES (?, ?, ?, ?, ?)""", (action, target_ref, actor, detail[:500], _now()))


def _prune_rate_limits(c, bucket, cutoff):
    c.execute("DELETE FROM rate_limits WHERE bucket = ? AND ts <= ?", (bucket, cutoff))


def rate_limit_is_blocked(bucket, rl_key, limit, window_seconds=60):
    """Check whether a persistent SQLite rate-limit bucket is already exhausted."""
    cutoff = time.time() - window_seconds
    with closing(_conn()) as c, c:
        _prune_rate_limits(c, bucket, cutoff)
        count = c.execute(
            "SELECT COUNT(*) FROM rate_limits WHERE bucket = ? AND rl_key = ? AND ts > ?",
            (bucket, rl_key, cutoff),
        ).fetchone()[0]
        return count >= limit


def record_rate_limit_hit(bucket, rl_key, window_seconds=60):
    """Record a rate-limit hit in SQLite (used for failure-only buckets like failed staff auth)."""
    now = time.time()
    cutoff = now - window_seconds
    with closing(_conn()) as c, c:
        _prune_rate_limits(c, bucket, cutoff)
        c.execute("INSERT INTO rate_limits (bucket, rl_key, ts) VALUES (?, ?, ?)", (bucket, rl_key, now))


def rate_limit_exceeded(bucket, rl_key, limit, window_seconds=60):
    """Persistent sliding-window rate limit backed by SQLite so limits survive restarts."""
    now = time.time()
    cutoff = now - window_seconds
    with closing(_conn()) as c, c:
        _prune_rate_limits(c, bucket, cutoff)
        c.execute("INSERT INTO rate_limits (bucket, rl_key, ts) VALUES (?, ?, ?)", (bucket, rl_key, now))
        count = c.execute(
            "SELECT COUNT(*) FROM rate_limits WHERE bucket = ? AND rl_key = ? AND ts > ?",
            (bucket, rl_key, cutoff),
        ).fetchone()[0]
        return count > limit


def clear_rate_limits():
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM rate_limits")


COMPLAINT_CATEGORIES = ("fake_website", "fake_app", "call_or_message", "payment_fraud", "impersonation", "other")
COMPLAINT_STATUSES = ("received", "under_review", "needs_information", "draft_prepared", "closed")


def create_complaint(complaint_ref, token_hash, category, incident_date, suspect_identifier,
                     description, loss_amount, evidence_notes, contact_email, user_id=None,
                     scan_id=None, scan_facts=None, draft_text=None):
    now = _now()
    with closing(_conn()) as c, c:
        cur = c.execute("""INSERT INTO complaints
            (complaint_ref, tracking_token_hash, category, incident_date, suspect_identifier,
             description, loss_amount, evidence_notes, contact_email, status, user_id, scan_id, scan_facts_json, draft_text, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,'received',?,?,?,?,?,?)""",
            (complaint_ref, token_hash, category, incident_date, suspect_identifier, description,
             loss_amount, evidence_notes, contact_email, user_id, scan_id,
             json.dumps(scan_facts) if scan_facts else None, draft_text or None, now, now))
        c.execute("INSERT INTO complaint_events (complaint_id,status,note,actor,created_at) VALUES (?,?,'','system',?)",
                  (cur.lastrowid, "received", now))
        return cur.lastrowid


def get_complaint_for_tracking(complaint_ref, token_hash):
    with closing(_conn()) as c:
        row = c.execute("SELECT * FROM complaints WHERE complaint_ref=?", (complaint_ref,)).fetchone()
    if not row or not hmac.compare_digest(row["tracking_token_hash"], token_hash):
        return None
    return row


def delete_complaint_for_tracking(complaint_ref, token_hash):
    with closing(_conn()) as c, c:
        row = c.execute("SELECT id, tracking_token_hash FROM complaints WHERE complaint_ref=?",
                        (complaint_ref,)).fetchone()
        if not row or not hmac.compare_digest(row["tracking_token_hash"], token_hash):
            return False
        c.execute("DELETE FROM complaint_events WHERE complaint_id=?", (row["id"],))
        c.execute("DELETE FROM complaints WHERE id=?", (row["id"],))
        return True


def list_complaints(limit=50, status=None):
    with closing(_conn()) as c:
        if status:
            return c.execute("SELECT * FROM complaints WHERE status=? ORDER BY created_at DESC LIMIT ?",
                             (status, limit)).fetchall()
        return c.execute("SELECT * FROM complaints ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()


def update_complaint_status(complaint_ref, status, note="", actor="admin"):
    now = _now()
    with closing(_conn()) as c, c:
        row = c.execute("SELECT id FROM complaints WHERE complaint_ref=?", (complaint_ref,)).fetchone()
        if not row:
            return False
        c.execute("UPDATE complaints SET status=?,status_note=?,updated_at=? WHERE id=?",
                  (status, note, now, row["id"]))
        c.execute("INSERT INTO complaint_events (complaint_id,status,note,actor,created_at) VALUES (?,?,?,?,?)",
                  (row["id"], status, note, actor, now))
        return True


def complaint_events(complaint_id):
    with closing(_conn()) as c:
        return c.execute("SELECT status,note,created_at FROM complaint_events WHERE complaint_id=? ORDER BY id",
                         (complaint_id,)).fetchall()


def delete_complaints_older_than(days=90):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM complaint_events WHERE complaint_id IN (SELECT id FROM complaints WHERE created_at < ?)",
                  (cutoff,))
        deleted = c.execute("DELETE FROM complaints WHERE created_at < ?", (cutoff,)).rowcount
        c.execute("DELETE FROM complaint_events WHERE complaint_id NOT IN (SELECT id FROM complaints)")
        return deleted


FEEDBACK_CATEGORIES = (
    "false_positive",
    "false_negative",
    "unclear_explanation",
    "helpful_report",
    "other",
)


def add_feedback(scan_id, target_type, category, comment, user_id=None):
    """Store user feedback separately from scan verdicts (never mutates scan results)."""
    feedback_id = "NGF-" + uuid.uuid4().hex[:10].upper()
    with closing(_conn()) as c, c:
        c.execute("""INSERT INTO feedback (feedback_id, scan_id, target_type, category, comment, user_id, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
                  (feedback_id, scan_id, target_type, category, comment, user_id, _now()))
    return feedback_id


def feedback_summary(limit=20):
    """Return aggregate feedback counts by category and recent anonymized entries."""
    with closing(_conn()) as c:
        total = c.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
        rows = c.execute("SELECT category, COUNT(*) AS cnt FROM feedback GROUP BY category").fetchall()
        counts = {cat: 0 for cat in FEEDBACK_CATEGORIES}
        for r in rows:
            counts[r["category"]] = r["cnt"]
        recent = c.execute("""SELECT feedback_id, scan_id, target_type, category, comment, created_at
                              FROM feedback ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    return {
        "total": total,
        "categories": [
            {
                "category": cat,
                "count": counts[cat],
                "percentage": round((counts[cat] / total) * 100, 1) if total else 0.0,
            }
            for cat in FEEDBACK_CATEGORIES
        ],
        "recent": [
            {
                "feedback_id": r["feedback_id"],
                "scan_id": r["scan_id"],
                "target_type": r["target_type"],
                "category": r["category"],
                "comment": r["comment"],
                "created_at": r["created_at"],
            }
            for r in recent
        ],
    }
