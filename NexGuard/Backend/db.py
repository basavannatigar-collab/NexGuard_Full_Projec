"""NexGuard persistence: SQLite locally and pooled PostgreSQL when DATABASE_URL is set."""
import hashlib, hmac, json, os, re, sqlite3, time, uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone

DB_PATH = os.environ.get("NEXGUARD_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nexguard.db"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_POSTGRES = bool(DATABASE_URL)
HOSTED_RUNTIME = os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes", "on")
_postgres_pool = None


class _HybridRow(dict):
    """Mapping row that also supports SQLite's positional row[index] access."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


class _PostgresCursor:
    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    @staticmethod
    def _row(row):
        return _HybridRow(row) if row is not None else None

    def fetchone(self):
        return self._row(self._cursor.fetchone())

    def fetchall(self):
        return [self._row(row) for row in self._cursor.fetchall()]

    @property
    def rowcount(self):
        return self._cursor.rowcount


class _PostgresConnection:
    def __init__(self, connection, pool):
        self._connection = connection
        self._pool = pool
        self._closed = False

    def execute(self, sql, params=()):
        translated = _translate_postgres_sql(sql)
        is_insert = bool(re.match(r"\s*INSERT\s+INTO\b", translated, re.I))
        if is_insert and not re.search(r"\bRETURNING\b", translated, re.I):
            translated = translated.rstrip().rstrip(";") + " RETURNING id"
        cursor = self._connection.execute(translated, tuple(params))
        inserted_id = None
        if is_insert and re.search(r"\bRETURNING\s+id\s*$", translated, re.I):
            row = cursor.fetchone()
            if row is not None:
                inserted_id = row["id"]
        return _PostgresCursor(cursor, inserted_id)

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        if not self._closed:
            self._closed = True
            # Read-only queries also open transactions in psycopg. Return an
            # idle connection to the pool without triggering pool warnings.
            try:
                if self._connection.info.transaction_status != 0:
                    self._connection.rollback()
            except Exception:
                self._connection.close()
            finally:
                self._pool.putconn(self._connection)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.commit()
        else:
            self.rollback()


def _translate_postgres_sql(sql):
    """Translate the intentionally small SQLite SQL subset used by this module."""
    text = str(sql)
    if re.match(r"\s*BEGIN\s+IMMEDIATE\b", text, re.I):
        text = re.sub(r"\bBEGIN\s+IMMEDIATE\b", "BEGIN", text, count=1, flags=re.I)
    # PostgreSQL stores normalized lowercase addresses/names and enforces
    # case-insensitive uniqueness through lower() indexes. Translate the few
    # SQLite COLLATE NOCASE comparisons explicitly rather than relying on a
    # database-wide locale or installing a PostgreSQL extension.
    for column in ("email", "username"):
        text = re.sub(rf"\b((?:\w+\.)?{column})\s*=\s*\?\s*COLLATE\s+NOCASE", r"LOWER(\1) = LOWER(?)", text, flags=re.I)
        text = re.sub(rf"\b((?:\w+\.)?{column})\s*<>\s*\?\s*COLLATE\s+NOCASE", r"LOWER(\1) <> LOWER(?)", text, flags=re.I)
    text = re.sub(r"\s+COLLATE\s+NOCASE\b", "", text, flags=re.I)
    text = re.sub(r"\b([a-z_][a-z0-9_.]*)\s+IS\s+\?", r"\1 IS NOT DISTINCT FROM ?", text, flags=re.I)
    return text.replace("?", "%s")


def _pg_pool():
    global _postgres_pool
    if _postgres_pool is None:
        from psycopg_pool import ConnectionPool
        from psycopg.rows import dict_row
        _postgres_pool = ConnectionPool(
            conninfo=DATABASE_URL,
            min_size=0,
            max_size=max(1, min(int(os.environ.get("NEXGUARD_DB_POOL_SIZE", "4")), 8)),
            timeout=15,
            max_idle=60,
            max_lifetime=240,
            check=ConnectionPool.check_connection,
            kwargs={"autocommit": False, "row_factory": dict_row, "connect_timeout": 15,
                    "prepare_threshold": None},
            open=True,
        )
    return _postgres_pool


def _is_integrity_error(exc):
    return isinstance(exc, sqlite3.IntegrityError) or getattr(exc, "sqlstate", None) == "23505"

def _conn():
    if USE_POSTGRES:
        pool = _pg_pool()
        return _PostgresConnection(pool.getconn(), pool)
    if HOSTED_RUNTIME:
        raise RuntimeError("Durable database is not configured for this hosted runtime.")
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c

def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def init_db():
    if USE_POSTGRES:
        return _init_postgres_db()
    with closing(_conn()) as c, c:
        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            username TEXT,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        user_cols = {row[1] for row in c.execute("PRAGMA table_info(users)")}
        if "username" not in user_cols:
            c.execute("ALTER TABLE users ADD COLUMN username TEXT")
        reserved = {"admin", "support", "root", "nexguard", "system", "help", "api", "null", "undefined"}
        used = set()
        for row in c.execute("SELECT id,email,username FROM users ORDER BY id").fetchall():
            name = str(row["username"] or "").strip().lower()
            if not re.fullmatch(r"[a-z][a-z0-9_]{2,31}", name) or name in reserved or name in used:
                base = re.sub(r"[^a-z0-9_]", "_", row["email"].split("@", 1)[0].lower()).strip("_")
                if not base or not base[0].isalpha():
                    base = f"user{row['id']}"
                if len(base) < 3:
                    base = (base + "_user")[:32]
                if base in reserved:
                    base = ("user_" + base)[:32]
                name = base[:32]
                suffix = 2
                while name in used or name in reserved:
                    tail = f"_{suffix}"
                    name = base[:32-len(tail)] + tail
                    suffix += 1
            c.execute("UPDATE users SET username=? WHERE id=?", (name, row["id"]))
            used.add(name)
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique ON users(username COLLATE NOCASE)")
        c.execute("""CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id),
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            email_key TEXT NOT NULL,
            requested_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS pending_registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            username TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            requested_at TEXT NOT NULL)""")
        pending_cols = {row[1] for row in c.execute("PRAGMA table_info(pending_registrations)")}
        if "username" not in pending_cols:
            c.execute("ALTER TABLE pending_registrations ADD COLUMN username TEXT NOT NULL DEFAULT ''")
            # Old pending challenges have no user-chosen username and cannot safely create the new account shape.
            c.execute("UPDATE pending_registrations SET used=1,password_hash='',otp_hash='' WHERE used=0")
        c.execute("""CREATE TABLE IF NOT EXISTS account_delete_otps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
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
        support_cols = {row[1] for row in c.execute("PRAGMA table_info(support_messages)")}
        if "scan_id" not in support_cols:
            c.execute("ALTER TABLE support_messages ADD COLUMN scan_id TEXT")
        if "scan_facts_json" not in support_cols:
            c.execute("ALTER TABLE support_messages ADD COLUMN scan_facts_json TEXT")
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
        c.execute("""CREATE TABLE IF NOT EXISTS provider_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider TEXT NOT NULL,
            scope TEXT NOT NULL,
            cache_key TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            UNIQUE(provider, scope, cache_key))""")
        c.execute("CREATE INDEX IF NOT EXISTS provider_cache_expiry_idx ON provider_cache(expires_at)")


def _init_postgres_db():
    """Create/upgrade hosted tables idempotently without executing SQLite DDL."""
    statements = (
        """CREATE TABLE IF NOT EXISTS users (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            username TEXT,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL)""",
        "CREATE UNIQUE INDEX IF NOT EXISTS users_email_ci_unique ON users (LOWER(email))",
        "CREATE UNIQUE INDEX IF NOT EXISTS users_username_ci_unique ON users (LOWER(username)) WHERE username IS NOT NULL",
        """CREATE TABLE IF NOT EXISTS password_resets (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            user_id BIGINT REFERENCES users(id), otp_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0, email_key TEXT NOT NULL, requested_at TEXT NOT NULL)""",
        "CREATE INDEX IF NOT EXISTS password_resets_email_key_idx ON password_resets(email_key, requested_at)",
        """CREATE TABLE IF NOT EXISTS pending_registrations (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            email TEXT NOT NULL UNIQUE, username TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL,
            otp_hash TEXT NOT NULL, expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
            requested_at TEXT NOT NULL)""",
        "CREATE UNIQUE INDEX IF NOT EXISTS pending_registrations_email_ci_unique ON pending_registrations (LOWER(email))",
        """CREATE TABLE IF NOT EXISTS account_delete_otps (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            otp_hash TEXT NOT NULL, expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
            requested_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS scans (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            scan_id TEXT NOT NULL UNIQUE, item_key TEXT NOT NULL UNIQUE, target_type TEXT NOT NULL,
            target_name TEXT NOT NULL, size_bytes BIGINT, sha256 TEXT, status TEXT NOT NULL,
            risk_level TEXT NOT NULL, risk_score INTEGER, note TEXT, indicators_json TEXT NOT NULL,
            created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, times_submitted INTEGER NOT NULL DEFAULT 1,
            user_id BIGINT REFERENCES users(id), meta_json TEXT)""",
        "CREATE INDEX IF NOT EXISTS scans_user_history_idx ON scans(user_id, last_seen_at DESC)",
        """CREATE TABLE IF NOT EXISTS support_messages (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            name TEXT NOT NULL, email TEXT NOT NULL, topic TEXT NOT NULL, message TEXT NOT NULL,
            created_at TEXT NOT NULL, scan_id TEXT, scan_facts_json TEXT)""",
        """CREATE TABLE IF NOT EXISTS feedback (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            feedback_id TEXT NOT NULL UNIQUE, scan_id TEXT, target_type TEXT, category TEXT NOT NULL,
            comment TEXT, user_id BIGINT REFERENCES users(id), created_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS complaints (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            complaint_ref TEXT NOT NULL UNIQUE, tracking_token_hash TEXT NOT NULL,
            category TEXT NOT NULL, incident_date TEXT, suspect_identifier TEXT NOT NULL,
            description TEXT NOT NULL, loss_amount TEXT, evidence_notes TEXT, contact_email TEXT,
            status TEXT NOT NULL DEFAULT 'received', status_note TEXT, user_id BIGINT REFERENCES users(id),
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL, scan_id TEXT,
            scan_facts_json TEXT, draft_text TEXT)""",
        "CREATE INDEX IF NOT EXISTS complaints_created_at_idx ON complaints(created_at)",
        """CREATE TABLE IF NOT EXISTS complaint_events (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            complaint_id BIGINT NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
            status TEXT NOT NULL, note TEXT, actor TEXT NOT NULL, created_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS admin_audit_logs (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            action TEXT NOT NULL, target_ref TEXT, actor TEXT NOT NULL, detail TEXT, created_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS rate_limits (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            bucket TEXT NOT NULL, rl_key TEXT NOT NULL, ts DOUBLE PRECISION NOT NULL)""",
        "CREATE INDEX IF NOT EXISTS rate_limits_lookup_idx ON rate_limits(bucket, rl_key, ts)",
        """CREATE TABLE IF NOT EXISTS provider_cache (
            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            provider TEXT NOT NULL, scope TEXT NOT NULL, cache_key TEXT NOT NULL,
            payload_json TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            UNIQUE(provider, scope, cache_key))""",
    )
    with closing(_conn()) as c, c:
        # Concurrent cold starts must not race on CREATE/ALTER statements.
        c.execute("SELECT pg_advisory_xact_lock(?)", (184739201,))
        for statement in statements:
            c.execute(statement)
        # Idempotent additions for databases created by early hosted builds.
        c.execute("ALTER TABLE scans ADD COLUMN IF NOT EXISTS meta_json TEXT")
        c.execute("ALTER TABLE support_messages ADD COLUMN IF NOT EXISTS scan_id TEXT")
        c.execute("ALTER TABLE support_messages ADD COLUMN IF NOT EXISTS scan_facts_json TEXT")
        c.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS scan_id TEXT")
        c.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS scan_facts_json TEXT")
        c.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS draft_text TEXT")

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
    except Exception as exc:      # two identical items arrived at the same moment
        if not _is_integrity_error(exc):
            raise
    return find(key, user_id)

def list_scans(user_id, limit=100, offset=0):
    if user_id is None:
        return []
    with closing(_conn()) as c:
        return c.execute("SELECT * FROM scans WHERE user_id = ? ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?",
                         (user_id, limit, max(0, offset))).fetchall()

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
                  "coverage", "pipeline_steps", "why_breakdown", "qr_info", "apk_info", "external_lookups"):
        if field in meta:
            out[field] = meta[field]
    return out


def _fallback_username(email, taken):
    reserved = {"admin", "support", "root", "nexguard", "system", "help", "api", "null", "undefined"}
    base = re.sub(r"[^a-z0-9_]", "_", str(email).split("@", 1)[0].lower()).strip("_")
    if not base or not base[0].isalpha():
        base = "user"
    if len(base) < 3:
        base = (base + "_user")[:32]
    if base in reserved:
        base = ("user_" + base)[:32]
    candidate = base[:32]
    suffix = 2
    while candidate in taken or candidate in reserved:
        tail = f"_{suffix}"
        candidate = base[:32-len(tail)] + tail
        suffix += 1
    return candidate

def create_user(email, password_hash, username=None):
    """Create an account; returns False when email or username already exists."""
    try:
        with closing(_conn()) as c, c:
            normalized_email = str(email).strip().lower()
            if username is None:
                taken = {row[0].lower() for row in c.execute("SELECT username FROM users WHERE username IS NOT NULL")}
                normalized_username = _fallback_username(normalized_email, taken)
            else:
                normalized_username = str(username).strip().lower()
            c.execute("INSERT INTO users (email, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
                      (normalized_email, normalized_username, password_hash, _now()))
        return True
    except Exception as exc:
        if not _is_integrity_error(exc):
            raise
        return False

def get_user(email):
    with closing(_conn()) as c:
        return c.execute("SELECT id, email, username, password_hash FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()

def get_user_by_username(username):
    with closing(_conn()) as c:
        return c.execute("SELECT id, email, username, password_hash FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()

def username_taken(username, for_email=None):
    with closing(_conn()) as c:
        if for_email is None:
            row = c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE UNION ALL SELECT 1 FROM pending_registrations WHERE username=? COLLATE NOCASE AND used=0 LIMIT 1", (username, username)).fetchone()
        else:
            row = c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE UNION ALL SELECT 1 FROM pending_registrations WHERE username=? COLLATE NOCASE AND email<>? COLLATE NOCASE AND used=0 LIMIT 1", (username, username, for_email)).fetchone()
        return row is not None

def get_user_by_id(user_id):
    with closing(_conn()) as c:
        return c.execute("SELECT id, email, username FROM users WHERE id = ?", (user_id,)).fetchone()

def create_pending_registration(email, username, password_hash, otp_hash, expires_at):
    """Replace any unused registration challenge for this email and return its row id."""
    now = _now()
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM pending_registrations WHERE requested_at < ?", (
            (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds"),))
        c.execute("""INSERT INTO pending_registrations(email,username,password_hash,otp_hash,expires_at,used,requested_at)
                     VALUES(?,?,?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET
                     username=excluded.username, password_hash=excluded.password_hash, otp_hash=excluded.otp_hash,
                     expires_at=excluded.expires_at, used=0, requested_at=excluded.requested_at""",
                  (email, username, password_hash, otp_hash, expires_at, now))
        return c.execute("SELECT id FROM pending_registrations WHERE email=? COLLATE NOCASE", (email,)).fetchone()[0]

def cleanup_pending_registrations():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM pending_registrations WHERE requested_at<?", (cutoff,)).rowcount

def cleanup_account_delete_otps():
    now = _now()
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM account_delete_otps WHERE expires_at<=? OR used=1", (now,)).rowcount

def pending_registration(email):
    with closing(_conn()) as c:
        return c.execute("SELECT * FROM pending_registrations WHERE email=? COLLATE NOCASE", (email,)).fetchone()

def discard_pending_registration(registration_id):
    with closing(_conn()) as c, c:
        c.execute("UPDATE pending_registrations SET used=1,password_hash='',otp_hash='' WHERE id=? AND used=0", (registration_id,))

def verify_pending_registration(email, otp_hash):
    """Atomically consume a valid code and create the account."""
    now = _now()
    with closing(_conn()) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("""SELECT id,username,password_hash FROM pending_registrations
                           WHERE email=? COLLATE NOCASE AND otp_hash=? AND used=0 AND expires_at>?"""
                        + (" FOR UPDATE" if USE_POSTGRES else ""),
                        (email, otp_hash, now)).fetchone()
        if not row:
            c.rollback()
            return False
        try:
            c.execute("INSERT INTO users(email,username,password_hash,created_at) VALUES(?,?,?,?)",
                      (email, row["username"], row["password_hash"], now))
        except Exception as exc:
            if not _is_integrity_error(exc):
                raise
            c.rollback()
            return False
        c.execute("UPDATE pending_registrations SET used=1,password_hash='',otp_hash='' WHERE id=? AND used=0", (row["id"],))
        c.commit()
        return True

def create_account_delete_otp(user_id, otp_hash, expires_at):
    now = _now()
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM account_delete_otps WHERE expires_at<=? OR used=1", (now,))
        c.execute("UPDATE account_delete_otps SET used=1,otp_hash='' WHERE user_id=? AND used=0", (user_id,))
        cur = c.execute("""INSERT INTO account_delete_otps(user_id,otp_hash,expires_at,used,requested_at)
                           VALUES(?,?,?,0,?)""", (user_id, otp_hash, expires_at, now))
        return cur.lastrowid

def discard_account_delete_otp(challenge_id):
    with closing(_conn()) as c, c:
        c.execute("UPDATE account_delete_otps SET used=1,otp_hash='' WHERE id=? AND used=0", (challenge_id,))

def delete_account_with_otp(user_id, otp_hash):
    """Consume a valid OTP and erase all account-owned rows in one transaction."""
    now = _now()
    with closing(_conn()) as c:
        c.execute("BEGIN IMMEDIATE")
        challenge = c.execute("""SELECT id FROM account_delete_otps WHERE user_id=? AND otp_hash=?
                                AND used=0 AND expires_at>? ORDER BY id DESC LIMIT 1"""
                              + (" FOR UPDATE" if USE_POSTGRES else ""),
                              (user_id, otp_hash, now)).fetchone()
        user = c.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
        if not challenge or not user:
            c.rollback()
            return False
        email_key = hashlib.sha256(user["email"].lower().encode("utf-8")).hexdigest()
        c.execute("UPDATE account_delete_otps SET used=1,otp_hash='' WHERE id=?", (challenge["id"],))
        c.execute("DELETE FROM scans WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM feedback WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM complaints WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM password_resets WHERE user_id=? OR email_key=?", (user_id, email_key))
        c.execute("DELETE FROM pending_registrations WHERE email=? COLLATE NOCASE", (user["email"],))
        c.execute("DELETE FROM rate_limits WHERE bucket IN ('login_email_fail','reset_email','reset_send_email','reset_verify_email','registration_email','registration_check','account_delete_send','account_delete_check') AND rl_key=?", (email_key,))
        c.execute("DELETE FROM users WHERE id=?", (user_id,))
        c.commit()
        return True

def invalidate_password_resets(email_key):
    with closing(_conn()) as c, c:
        c.execute("UPDATE password_resets SET used=1 WHERE email_key=? AND used=0", (email_key,))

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
                        ORDER BY pr.id DESC LIMIT 1"""
                    + (" FOR UPDATE OF pr" if USE_POSTGRES else ""),
                    (email, email_key, otp_hash, now)).fetchone()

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


def add_support_message(name, email, topic, message, scan_id=None, scan_facts=None):
    with closing(_conn()) as c, c:
        cursor = c.execute("""INSERT INTO support_messages
                              (name, email, topic, message, created_at, scan_id, scan_facts_json)
                              VALUES (?, ?, ?, ?, ?, ?, ?)""",
                           (name, email, topic, message, _now(), scan_id,
                            json.dumps(scan_facts) if scan_facts else None))
        return cursor.lastrowid


def list_support_messages(limit=50):
    with closing(_conn()) as c:
        return c.execute("""SELECT id, name, email, topic, message, created_at, scan_id, scan_facts_json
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


def _lock_rate_limit(c, bucket, rl_key):
    if USE_POSTGRES:
        # Serialize updates for this one bucket/key across concurrent function instances.
        c.execute("SELECT pg_advisory_xact_lock(hashtext(?))", (f"{bucket}:{rl_key}",))


def rate_limit_is_blocked(bucket, rl_key, limit, window_seconds=60):
    """Check whether a persistent SQLite rate-limit bucket is already exhausted."""
    cutoff = time.time() - window_seconds
    with closing(_conn()) as c, c:
        _lock_rate_limit(c, bucket, rl_key)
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
        _lock_rate_limit(c, bucket, rl_key)
        _prune_rate_limits(c, bucket, cutoff)
        c.execute("INSERT INTO rate_limits (bucket, rl_key, ts) VALUES (?, ?, ?)", (bucket, rl_key, now))


def rate_limit_exceeded(bucket, rl_key, limit, window_seconds=60):
    """Persistent sliding-window rate limit backed by SQLite so limits survive restarts."""
    now = time.time()
    cutoff = now - window_seconds
    with closing(_conn()) as c, c:
        _lock_rate_limit(c, bucket, rl_key)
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


def get_provider_cache(provider, scope, cache_key, now=None):
    """Read one unexpired provider result. Scope keeps local and consented lookups separate."""
    current = now or _now()
    with closing(_conn()) as c:
        row = c.execute("""SELECT payload_json FROM provider_cache
                           WHERE provider=? AND scope=? AND cache_key=? AND expires_at>?""",
                        (provider, scope, cache_key, current)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row["payload_json"])
        except (TypeError, ValueError):
            return None


def put_provider_cache(provider, scope, cache_key, payload, expires_at, now=None):
    """Upsert a provider result with explicit scope and expiry."""
    created = now or _now()
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    with closing(_conn()) as c, c:
        c.execute("""INSERT INTO provider_cache(provider,scope,cache_key,payload_json,created_at,expires_at)
                     VALUES(?,?,?,?,?,?) ON CONFLICT(provider,scope,cache_key) DO UPDATE SET
                     payload_json=excluded.payload_json,created_at=excluded.created_at,expires_at=excluded.expires_at""",
                  (provider, scope, cache_key, encoded, created, expires_at))


def prune_provider_cache(now=None):
    current = now or _now()
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM provider_cache WHERE expires_at<=?", (current,)).rowcount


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


def delete_feedback_older_than(days=90):
    """Delete expired feedback notes and their associated metadata."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with closing(_conn()) as c, c:
        return c.execute("DELETE FROM feedback WHERE created_at < ?", (cutoff,)).rowcount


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


def feedback_summary():
    """Return category aggregates only; individual notes and scan metadata stay private."""
    with closing(_conn()) as c:
        total = c.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
        rows = c.execute("SELECT category, COUNT(*) AS cnt FROM feedback GROUP BY category").fetchall()
        counts = {cat: 0 for cat in FEEDBACK_CATEGORIES}
        for r in rows:
            counts[r["category"]] = r["cnt"]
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
    }
