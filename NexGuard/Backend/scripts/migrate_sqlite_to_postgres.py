"""Dry-run-first, read-only-source SQLite to PostgreSQL migration.

Preview: python scripts/migrate_sqlite_to_postgres.py PATH_TO_SQLITE_DB
Apply:   python scripts/migrate_sqlite_to_postgres.py PATH_TO_SQLITE_DB --apply

The default is a read-only preview. Applying requires DATABASE_URL and copies
rows in one destination transaction. The SQLite source is never modified.
"""
import argparse
import os
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import db  # noqa: E402

TABLES = (
    "users", "password_resets", "pending_registrations", "account_delete_otps",
    "scans", "support_messages", "feedback", "complaints", "complaint_events",
    "admin_audit_logs", "rate_limits", "provider_cache",
)
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _source_tables(source):
    return {row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _source_columns(source, table):
    if not IDENTIFIER_RE.fullmatch(table):
        raise RuntimeError("Unsupported source table name.")
    columns = [row[1] for row in source.execute(f'PRAGMA table_info("{table}")')]
    if any(not IDENTIFIER_RE.fullmatch(column) for column in columns):
        raise RuntimeError("The source contains an unsupported column name.")
    return columns


def preview(source_path):
    """Read source schema and row counts only; do not connect to or mutate PG."""
    source_uri = Path(source_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source_uri, uri=True)) as source:
        source.row_factory = sqlite3.Row
        tables = _source_tables(source)
        summary = {}
        for table in TABLES:
            if table not in tables:
                continue
            columns = _source_columns(source, table)
            if "id" not in columns:
                continue
            summary[table] = source.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
        return summary


def migrate(source_path):
    """Copy source records, refusing to overwrite destination rows by ID."""
    if not db.USE_POSTGRES:
        raise RuntimeError("DATABASE_URL must point to the PostgreSQL destination.")
    source_uri = Path(source_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source_uri, uri=True)) as source:
        source.row_factory = sqlite3.Row
        tables = _source_tables(source)
        prepared = []
        for table in TABLES:
            if table not in tables:
                continue
            columns = _source_columns(source, table)
            if "id" not in columns:
                continue
            quoted_columns = ",".join('"' + column + '"' for column in columns)
            marks = ",".join("?" for _ in columns)
            insert_sql = (
                f'INSERT INTO "{table}" ({quoted_columns}) VALUES ({marks}) '
                "ON CONFLICT(id) DO NOTHING"
            )
            select_sql = f'SELECT {quoted_columns} FROM "{table}" WHERE id=?'
            prepared.append((table, columns, quoted_columns, insert_sql, select_sql))

        # Schema is idempotent; all user rows below share one transaction.
        db.init_db()
        processed = {table: 0 for table, *_ in prepared}
        copied = {table: 0 for table, *_ in prepared}
        with closing(db._conn()) as target, target:
            for table, columns, quoted_columns, insert_sql, select_sql in prepared:
                cursor = source.execute(f'SELECT {quoted_columns} FROM "{table}" ORDER BY id')
                while True:
                    batch = cursor.fetchmany(250)
                    if not batch:
                        break
                    for row in batch:
                        values = tuple(row[column] for column in columns)
                        existing = target.execute(select_sql, (row["id"],)).fetchone()
                        if existing is not None:
                            if tuple(existing[column] for column in columns) != values:
                                raise RuntimeError(
                                    f"Destination has conflicting data for {table} id {row['id']}; no rows were committed."
                                )
                        else:
                            target.execute(insert_sql, values)
                            copied[table] += 1
                        processed[table] += 1
            for table, *_ in prepared:
                target.execute(
                    "SELECT setval(pg_get_serial_sequence(?, 'id'), "
                    f"GREATEST(COALESCE(MAX(id),1),1), MAX(id) IS NOT NULL) FROM \"{table}\"",
                    (table,),
                )
        return {table: {"source": processed[table], "copied": copied[table]} for table, *_ in prepared}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="Path to the local SQLite database")
    parser.add_argument("--apply", action="store_true", help="Apply the migration; without this flag only preview counts are shown")
    args = parser.parse_args()
    try:
        if args.apply:
            counts = migrate(args.source)
            print("Migration applied (SQLite source was read-only):")
            for table, counts_for_table in counts.items():
                print(f"{table}: {counts_for_table['copied']} copied / {counts_for_table['source']} source rows")
        else:
            counts = preview(args.source)
            print("Dry run only; PostgreSQL was not modified. Add --apply after reviewing the destination and backup:")
            for table, count in counts.items():
                print(f"{table}: {count} source row(s)")
    except Exception as exc:
        raise SystemExit(f"Migration stopped ({type(exc).__name__}). Check the database configuration and source schema.")


if __name__ == "__main__":
    main()
