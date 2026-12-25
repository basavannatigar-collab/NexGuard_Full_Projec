"""Read-only admin CLI for inspecting NexGuard's SQLite database safely.

Usage:
  python db_admin.py users
  python db_admin.py scans
  python NexGuard\Backend\db_admin.py scan <SCAN_ID>
  python db_admin.py access
  python db_admin.py integrity

Never prints password hashes, OTP hashes, or session tokens.
"""
from __future__ import annotations

import getpass
import hmac
import json
import os
import sqlite3
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "nexguard.db"
ENV_PATH = BASE_DIR / ".env"


def _expected_token() -> str:
    tok = os.environ.get("NEXGUARD_ADMIN_TOKEN", "").strip()
    if not tok and ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("NEXGUARD_ADMIN_TOKEN="):
                tok = s.split("=", 1)[1].strip()
                break
    return tok


def require_admin_key() -> None:
    expected = _expected_token()
    if not expected:
        raise SystemExit("NEXGUARD_ADMIN_TOKEN is not set in NexGuard/Backend/.env.")
    entered = os.environ.get("NEXGUARD_ADMIN_KEY_INPUT", "").strip()
    if not entered:
        entered = getpass.getpass("Enter NexGuard admin secret key: ").strip()
    if not hmac.compare_digest(entered, expected):
        raise SystemExit("Access denied: wrong admin secret key.")


def _connect() -> sqlite3.Connection:
    if not DB_PATH.exists():
        raise SystemExit(f"Database not found: {DB_PATH}")
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _print_table(headers: list[str], rows: list[sqlite3.Row]) -> None:
    if not rows:
        print("(no rows)")
        return
    data = [[str(r[h] if r[h] is not None else "-") for h in headers] for r in rows]
    widths = [max(len(h), *(len(row[i]) for row in data)) for i, h in enumerate(headers)]
    fmt = " | ".join(f"{{:{w}}}" for w in widths)
    print(fmt.format(*headers))
    print("-+-".join("-" * w for w in widths))
    for row in data:
        print(fmt.format(*row))


def main() -> None:
    require_admin_key()
    cmd = (sys.argv[1] if len(sys.argv) > 1 else "users").lower()
    conn = _connect()
    if cmd == "users":
        rows = conn.execute(
            """
            SELECT u.user_key, u.username, u.email, p.display_name, u.status, u.created_at,
                   p.last_login_at, p.last_login_ip_hash,
                   (SELECT COUNT(*) FROM scans s WHERE s.user_id = u.id) AS scan_count,
                   (SELECT COUNT(*) FROM support_messages m WHERE m.user_id = u.id) AS support_count
            FROM users u
            LEFT JOIN user_profiles p ON p.user_id = u.id
            ORDER BY u.id DESC
            LIMIT 100
            """
        ).fetchall()
        _print_table(["user_key", "username", "email", "display_name", "status", "created_at", "last_login_at", "last_login_ip_hash", "scan_count", "support_count"], rows)
    elif cmd == "scans":
        rows = conn.execute(
            """
            SELECT s.scan_id, COALESCE(u.username, 'guest') AS username,
                   s.target_type, s.target_name, s.size_bytes, s.sha256,
                   s.risk_level, s.risk_score, s.status, s.times_submitted, s.created_at
            FROM scans s
            LEFT JOIN users u ON u.id = s.user_id
            ORDER BY s.id DESC
            LIMIT 50
            """
        ).fetchall()
        _print_table(["scan_id", "username", "target_type", "target_name", "size_bytes", "risk_level", "risk_score", "status", "times_submitted", "created_at"], rows)
    elif cmd == "scan":
        if len(sys.argv) < 3:
            raise SystemExit("Usage: python db_admin.py scan <SCAN_ID>")
        scan_id = sys.argv[2].strip()
        row = conn.execute(
            """
            SELECT s.*, COALESCE(u.username, 'guest') AS username
            FROM scans s
            LEFT JOIN users u ON u.id = s.user_id
            WHERE s.scan_id = ?
            """,
            (scan_id,),
        ).fetchone()
        if not row:
            raise SystemExit(f"Scan not found: {scan_id}")
        for field in ("scan_id", "username", "target_type", "target_name", "size_bytes", "sha256", "risk_level", "risk_score", "status", "verdict", "note", "times_submitted", "created_at", "last_seen_at"):
            print(f"{field}: {row[field] if row[field] is not None else '-'}")
        print("\n--- Findings ---")
        for ind in json.loads(row["indicators_json"] or "[]"):
            print(f"- [{ind.get('source', 'Local')}] ({ind.get('severity', '')}): {ind.get('evidence') or ind.get('title')}")
        meta = json.loads(row["meta_json"] or "{}")
        if isinstance(meta.get("apk_info"), dict):
            print("\n--- APK Info ---")
            print(json.dumps(meta["apk_info"], indent=2))
        engines = (meta.get("coverage") or {}).get("engines") or []
        if engines:
            print("\n--- Checks Run ---")
            for e in engines:
                print(f"- {e.get('name')} [{e.get('status')}]: {e.get('detail')}")
    elif cmd == "access":
        rows = conn.execute(
            """
            SELECT a.id, COALESCE(u.username, 'system/guest') AS username,
                   a.action, a.target, a.ip_hash, a.created_at
            FROM audit_log a
            LEFT JOIN users u ON u.id = a.actor_user_id
            ORDER BY a.id DESC
            LIMIT 100
            """
        ).fetchall()
        _print_table(["id", "username", "action", "target", "ip_hash", "created_at"], rows)
    elif cmd == "integrity":
        result = conn.execute("PRAGMA integrity_check").fetchone()[0]
        print(f"DB path: {DB_PATH}")
        print(f"integrity_check: {result}")
    else:
        raise SystemExit(f"Unknown command: {cmd}. Use: users | scans | scan <SCAN_ID> | access | integrity")


if __name__ == "__main__":
    main()
