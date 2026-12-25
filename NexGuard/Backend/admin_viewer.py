"""Local-only, read-only admin HTML dashboard generator for NexGuard's SQLite DB.

Usage (in VS Code terminal):
  python NexGuard\\Backend\\admin_viewer.py

Generates NexGuard/Backend/admin_report.html (gitignored).
Never exposed through Flask routes. Never prints password hashes, OTP hashes, or tokens.
"""
from __future__ import annotations

import getpass
import hmac
import html
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "nexguard.db"
ENV_PATH = BASE_DIR / ".env"
OUT_PATH = BASE_DIR / "admin_report.html"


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


def _esc(val: object) -> str:
    return html.escape("-" if val is None or val == "" else str(val), quote=True)


def _format_size(num: object) -> str:
    if not isinstance(num, (int, float)) or num < 0:
        return "-"
    if num < 1024:
        return f"{int(num)} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


def _scan_detail_html(row: sqlite3.Row) -> str:
    parts = []
    if row["sha256"]:
        parts.append(f'<div class="d-line"><span>SHA-256:</span> <code>{_esc(row["sha256"])}</code></div>')
    if row["note"]:
        parts.append(f'<div class="d-line"><span>Note:</span> {_esc(row["note"])}</div>')
    try:
        indicators = json.loads(row["indicators_json"] or "[]")
    except (TypeError, ValueError):
        indicators = []
    if isinstance(indicators, list) and indicators:
        items = []
        for ind in indicators[:10]:
            if not isinstance(ind, dict):
                continue
            src = _esc(ind.get("source") or "Local")
            sev = _esc(str(ind.get("severity") or "").upper())
            txt = _esc(ind.get("evidence") or ind.get("title") or "")
            items.append(f'<li><strong>{src}</strong> [{sev}]: {txt}</li>')
        if items:
            parts.append('<div class="d-block"><strong>Findings:</strong><ul>' + "".join(items) + "</ul></div>")
    try:
        meta = json.loads(row["meta_json"] or "{}")
    except (TypeError, ValueError):
        meta = {}
    if isinstance(meta, dict):
        apk = meta.get("apk_info")
        if isinstance(apk, dict):
            parts.append(
                '<div class="d-line"><span>APK Info:</span> '
                f'{_esc(apk.get("app_name"))} · pkg <code>{_esc(apk.get("package_name"))}</code> '
                f'· v{_esc(apk.get("version_name"))} ({_esc(apk.get("version_code"))}) '
                f'· {_esc(apk.get("requested_permissions"))} perms</div>'
            )
        cov = meta.get("coverage")
        engines = cov.get("engines") if isinstance(cov, dict) else None
        if isinstance(engines, list) and engines:
            eng_items = [
                f'<li><strong>{_esc(e.get("name"))}</strong> [{_esc(e.get("status"))}]: {_esc(e.get("detail"))}</li>'
                for e in engines[:15] if isinstance(e, dict)
            ]
            parts.append('<div class="d-block"><strong>Checks run:</strong><ul>' + "".join(eng_items) + "</ul></div>")
    return "".join(parts) or '<span class="muted">No extra details recorded.</span>'


def _scan_table_rows(rows: list[sqlite3.Row]) -> str:
    if not rows:
        return '<tr><td colspan="10" class="empty">No scans yet.</td></tr>'
    out = []
    for r in rows:
        risk = str(r["risk_level"] or "-").upper()
        cls = "bad" if risk in ("CRITICAL", "HIGH") else "warn" if risk == "MEDIUM" else "ok" if risk == "LOW" else ""
        sha_short = (str(r["sha256"])[:12] + "…") if r["sha256"] else "-"
        out.append(
            f"""<tr class="scan-main">
  <td><code>{_esc(r["scan_id"])}</code></td>
  <td>{_esc(r["username"])}</td>
  <td>{_esc(r["target_type"])}</td>
  <td>{_esc(r["target_name"])}</td>
  <td>{_esc(_format_size(r["size_bytes"]))}</td>
  <td title="{_esc(r["sha256"])}"><code>{_esc(sha_short)}</code></td>
  <td><span class="pill {cls}">{_esc(risk)}</span></td>
  <td>{_esc(r["risk_score"])}</td>
  <td>{_esc(r["times_submitted"])}</td>
  <td>{_esc(r["created_at"])}</td>
</tr>
<tr class="scan-detail"><td colspan="10">{_scan_detail_html(r)}</td></tr>"""
        )
    return "\n".join(out)


def _table_rows(rows: list[sqlite3.Row], cols: list[str], badge_col: str | None = None) -> str:
    if not rows:
        return f'<tr><td colspan="{len(cols)}" class="empty">No records yet.</td></tr>'
    out = []
    for r in rows:
        cells = []
        for c in cols:
            raw = r[c]
            val = _esc(raw)
            if c == badge_col:
                cls = str(raw or "").lower()
                if cls in ("critical", "high", "disabled", "deleted"):
                    cells.append(f'<td><span class="pill bad">{val}</span></td>')
                elif cls in ("medium", "warning"):
                    cells.append(f'<td><span class="pill warn">{val}</span></td>')
                elif cls in ("low", "active", "ok"):
                    cells.append(f'<td><span class="pill ok">{val}</span></td>')
                else:
                    cells.append(f'<td><span class="pill">{val}</span></td>')
            else:
                cells.append(f"<td>{val}</td>")
        out.append("<tr>" + "".join(cells) + "</tr>")
    return "\n".join(out)


def build_report() -> Path:
    if not DB_PATH.exists():
        raise SystemExit(f"Database not found: {DB_PATH}")
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        users = conn.execute(
            """
            SELECT u.user_key, u.username, u.email, u.status, u.created_at, u.updated_at,
                   p.display_name, p.last_login_at, p.last_login_ip_hash,
                   (SELECT COUNT(*) FROM scans s WHERE s.user_id = u.id) AS scan_count,
                   (SELECT COUNT(*) FROM support_messages m WHERE m.user_id = u.id) AS support_count
            FROM users u
            LEFT JOIN user_profiles p ON p.user_id = u.id
            ORDER BY u.id DESC
            LIMIT 200
            """
        ).fetchall()
        access = conn.execute(
            """
            SELECT a.id, COALESCE(u.username, 'system/guest') AS username,
                   a.action, a.target, a.ip_hash, a.created_at
            FROM audit_log a
            LEFT JOIN users u ON u.id = a.actor_user_id
            ORDER BY a.id DESC
            LIMIT 200
            """
        ).fetchall()
        scans = conn.execute(
            """
            SELECT s.scan_id, COALESCE(u.username, 'guest') AS username,
                   s.target_type, s.target_name, s.size_bytes, s.sha256,
                   s.status, s.risk_level, s.risk_score, s.verdict, s.note,
                   s.indicators_json, s.meta_json, s.times_submitted,
                   s.created_at, s.last_seen_at
            FROM scans s
            LEFT JOIN users u ON u.id = s.user_id
            ORDER BY s.id DESC
            LIMIT 200
            """
        ).fetchall()
        support = conn.execute(
            """
            SELECT support_ref, name, email, topic, status, message, created_at
            FROM support_messages
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()
        feedback = conn.execute(
            """
            SELECT id, scan_id, category, comment, created_at
            FROM feedback
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_access = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        total_support = conn.execute("SELECT COUNT(*) FROM support_messages").fetchone()[0]
    finally:
        conn.close()

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>NexGuard Admin Database Viewer (Local Only)</title>
  <style>
    :root {{
      --bg: #05110e;
      --panel: #0a1f19;
      --line: rgba(34,197,94,.18);
      --text: #e6f4ee;
      --muted: #8ab0a1;
      --accent: #22c55e;
      --bad: #f87171;
      --warn: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: radial-gradient(circle at 20% 0%, #0d2b22, var(--bg) 52%);
      color: var(--text); min-height: 100vh; padding: 20px;
    }}
    .wrap {{ max-width: 1220px; margin: 0 auto; }}
    .topbar {{
      display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
      padding: 14px 18px; border-radius: 14px; background: var(--panel); border: 1px solid var(--line);
      margin-bottom: 16px;
    }}
    .brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.05rem; letter-spacing: .01em; }}
    .brand svg {{ color: var(--accent); }}
    .meta {{ font-size: .8rem; color: var(--muted); }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 16px; }}
    .kpi {{
      background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px;
    }}
    .kpi span {{ display: block; font-size: .75rem; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }}
    .kpi strong {{ display: block; margin-top: 4px; font-size: 1.5rem; color: var(--text); }}
    .controls {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }}
    .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .tab {{
      border: 1px solid var(--line); background: var(--panel); color: var(--muted);
      padding: 7px 14px; border-radius: 999px; font-size: .85rem; cursor: pointer;
    }}
    .tab.active {{ background: rgba(34,197,94,.16); color: var(--text); border-color: rgba(34,197,94,.5); font-weight: 600; }}
    .search {{
      background: #061713; border: 1px solid var(--line); color: var(--text);
      padding: 8px 12px; border-radius: 9px; min-width: 240px; font-size: .86rem;
    }}
    .card {{
      background: var(--panel); border: 1px solid var(--line); border-radius: 14px; overflow: hidden;
    }}
    .card-head {{
      padding: 13px 16px; border-bottom: 1px solid var(--line); font-weight: 600; font-size: .95rem;
      display: flex; align-items: center; justify-content: space-between;
    }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: .84rem; }}
    th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid rgba(255,255,255,.06); white-space: nowrap; }}
    th {{ color: var(--accent); font-weight: 600; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; background: rgba(0,0,0,.18); }}
    tr:hover td {{ background: rgba(34,197,94,.05); }}
    .empty {{ text-align: center; color: var(--muted); padding: 26px !important; }}
    .pill {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: .74rem; font-weight: 600; background: rgba(255,255,255,.08); }}
    .pill.ok {{ background: rgba(34,197,94,.16); color: #4ade80; }}
    .pill.warn {{ background: rgba(251,191,36,.16); color: var(--warn); }}
    .pill.bad {{ background: rgba(248,113,113,.16); color: var(--bad); }}
    .pane {{ display: none; }}
    .pane.active {{ display: block; }}
    .note {{ margin-top: 12px; font-size: .78rem; color: var(--muted); }}
    .scan-detail td {{ background: rgba(0,0,0,.22); white-space: normal; font-size: .8rem; color: var(--muted); padding: 10px 16px 14px; border-bottom: 1px solid var(--line); }}
    .d-line {{ margin: 3px 0; }}
    .d-line span {{ color: var(--accent); font-weight: 600; }}
    .d-block {{ margin-top: 6px; }}
    .d-block strong {{ color: var(--text); }}
    .d-block ul {{ margin: 4px 0 0 18px; padding: 0; }}
    .d-block li {{ margin: 2px 0; }}
    code {{ color: #a7f3d0; font-size: .78rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <svg viewBox="0 0 24 24" width="22" height="22"><path d="M12 3 5 6v5.2c0 4.5 3 8.3 7 9.8 4-1.5 7-5.3 7-9.8V6l-7-3Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
        NexGuard · Admin Database Audit (Local Only)
      </div>
      <div class="meta">Generated: {_esc(generated_at)} · Integrity: {_esc(integrity)}</div>
    </header>

    <section class="kpis">
      <div class="kpi"><span>Registered Users</span><strong>{total_users}</strong></div>
      <div class="kpi"><span>Saved Scans</span><strong>{total_scans}</strong></div>
      <div class="kpi"><span>Access / Audit Logs</span><strong>{total_access}</strong></div>
      <div class="kpi"><span>Support Tickets</span><strong>{total_support}</strong></div>
    </section>

    <div class="controls">
      <div class="tabs" role="tablist">
        <button class="tab active" type="button" data-tab="scans">Recent Scans ({len(scans)})</button>
        <button class="tab" type="button" data-tab="users">Users ({len(users)})</button>
        <button class="tab" type="button" data-tab="access">User Access Logs ({len(access)})</button>
        <button class="tab" type="button" data-tab="support">Support ({len(support)})</button>
        <button class="tab" type="button" data-tab="feedback">Feedback ({len(feedback)})</button>
      </div>
      <input class="search" id="filterInput" type="search" placeholder="Filter rows (user, file, URL, SHA-256, malware)…" aria-label="Filter table rows">
    </div>

    <section class="card pane active" data-pane="scans">
      <div class="card-head">Recent Scans (Full Findings, Providers &amp; APK Info)</div>
      <div class="table-wrap"><table>
        <thead><tr><th>Scan ID</th><th>User</th><th>Type</th><th>Target</th><th>Size</th><th>SHA-256</th><th>Risk</th><th>Score</th><th>Times</th><th>Timestamp (UTC)</th></tr></thead>
        <tbody>{_scan_table_rows(scans)}</tbody>
      </table></div>
    </section>

    <section class="card pane" data-pane="users">
      <div class="card-head">Registered Users (Passwords &amp; OTPs Hidden)</div>
      <div class="table-wrap"><table>
        <thead><tr><th>User Key</th><th>Username</th><th>Email</th><th>Display Name</th><th>Status</th><th>Created At</th><th>Last Login</th><th>IP Hash</th><th>Scans</th><th>Tickets</th></tr></thead>
        <tbody>{_table_rows(users, ["user_key", "username", "email", "display_name", "status", "created_at", "last_login_at", "last_login_ip_hash", "scan_count", "support_count"], badge_col="status")}</tbody>
      </table></div>
    </section>

    <section class="card pane" data-pane="access">
      <div class="card-head">User Access Logs: Login / Logout &amp; Admin Events</div>
      <div class="table-wrap"><table>
        <thead><tr><th>ID</th><th>Username</th><th>Event Type</th><th>Target</th><th>IP Hash</th><th>Timestamp (UTC)</th></tr></thead>
        <tbody>{_table_rows(access, ["id", "username", "action", "target", "ip_hash", "created_at"])}</tbody>
      </table></div>
    </section>

    <section class="card pane" data-pane="support">
      <div class="card-head">Support Messages</div>
      <div class="table-wrap"><table>
        <thead><tr><th>Ref</th><th>Name</th><th>Email</th><th>Topic</th><th>Status</th><th>Message</th><th>Created At</th></tr></thead>
        <tbody>{_table_rows(support, ["support_ref", "name", "email", "topic", "status", "message", "created_at"], badge_col="status")}</tbody>
      </table></div>
    </section>

    <section class="card pane" data-pane="feedback">
      <div class="card-head">Private Scan Feedback</div>
      <div class="table-wrap"><table>
        <thead><tr><th>ID</th><th>Scan ID</th><th>Category</th><th>Comment</th><th>Created At</th></tr></thead>
        <tbody>{_table_rows(feedback, ["id", "scan_id", "category", "comment", "created_at"])}</tbody>
      </table></div>
    </section>

    <p class="note">Read-only snapshot from <code>NexGuard/Backend/nexguard.db</code>. Never exposed over HTTP. Password hashes, OTP hashes, and session tokens are never included. Re-run <code>python NexGuard\\Backend\\admin_viewer.py</code> to refresh.</p>
  </div>
  <script>
    const tabs = document.querySelectorAll('.tab');
    const panes = document.querySelectorAll('.pane');
    const input = document.getElementById('filterInput');
    function applyFilter() {{
      const q = (input.value || '').toLowerCase().trim();
      const active = document.querySelector('.pane.active');
      if (!active) return;
      if (active.dataset.pane === 'scans') {{
        const mains = active.querySelectorAll('tbody tr.scan-main');
        mains.forEach(tr => {{
          const detail = tr.nextElementSibling;
          const hay = (tr.textContent + ' ' + (detail ? detail.textContent : '')).toLowerCase();
          const show = !q || hay.includes(q);
          tr.style.display = show ? '' : 'none';
          if (detail) detail.style.display = show ? '' : 'none';
        }});
        return;
      }}
      active.querySelectorAll('tbody tr').forEach(tr => {{
        tr.style.display = (!q || tr.textContent.toLowerCase().includes(q)) ? '' : 'none';
      }});
    }}
    tabs.forEach(btn => btn.addEventListener('click', () => {{
      const key = btn.dataset.tab;
      tabs.forEach(t => t.classList.toggle('active', t === btn));
      panes.forEach(p => p.classList.toggle('active', p.dataset.pane === key));
      applyFilter();
    }}));
    input.addEventListener('input', applyFilter);
  </script>
</body>
</html>
"""
    OUT_PATH.write_text(page, encoding="utf-8")
    return OUT_PATH


if __name__ == "__main__":
    require_admin_key()
    path = build_report()
    print(f"Generated local admin dashboard: {path}")
