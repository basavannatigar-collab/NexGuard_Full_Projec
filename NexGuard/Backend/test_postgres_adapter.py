"""Pure unit coverage for the SQLite-to-PostgreSQL query adapter."""
import unittest
import os
import tempfile

import test_bootstrap  # noqa: F401, before importing application modules
import db


class PostgresSqlTranslationTests(unittest.TestCase):
    def test_begin_immediate_becomes_postgres_begin(self):
        self.assertEqual(db._translate_postgres_sql("BEGIN IMMEDIATE"), "BEGIN")

    def test_case_insensitive_email_and_username_comparisons(self):
        sql = "SELECT id FROM users WHERE email = ? COLLATE NOCASE AND username<>? COLLATE NOCASE"
        self.assertEqual(
            db._translate_postgres_sql(sql),
            "SELECT id FROM users WHERE LOWER(email) = LOWER(%s) AND LOWER(username) <> LOWER(%s)",
        )

    def test_qualified_email_comparison(self):
        sql = "SELECT pr.id FROM pending_registrations pr WHERE pr.email=? COLLATE NOCASE"
        self.assertEqual(
            db._translate_postgres_sql(sql),
            "SELECT pr.id FROM pending_registrations pr WHERE LOWER(pr.email) = LOWER(%s)",
        )

    def test_null_safe_comparison(self):
        self.assertEqual(
            db._translate_postgres_sql("SELECT * FROM scans WHERE user_id IS ?"),
            "SELECT * FROM scans WHERE user_id IS NOT DISTINCT FROM %s",
        )

    def test_regular_placeholders_are_translated(self):
        self.assertEqual(
            db._translate_postgres_sql("SELECT * FROM scans WHERE id=? LIMIT ? OFFSET ?"),
            "SELECT * FROM scans WHERE id=%s LIMIT %s OFFSET %s",
        )

    def test_hybrid_row_preserves_sqlite_positional_access(self):
        row = db._HybridRow({"id": 7, "email": "member@example.com"})
        self.assertEqual(row[0], 7)
        self.assertEqual(row["email"], "member@example.com")

    def test_provider_cache_is_scoped_and_expires(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_path = db.DB_PATH
            try:
                db.DB_PATH = os.path.join(tmp, "cache.sqlite")
                db.init_db()
                db.put_provider_cache("example", "external_consented", "url-key", {"status": "ok"},
                                      "2027-01-01T00:00:00+00:00", now="2026-12-18T00:00:00+00:00")
                self.assertEqual(db.get_provider_cache("example", "external_consented", "url-key",
                                                       now="2026-12-18T00:01:00+00:00"), {"status": "ok"})
                self.assertIsNone(db.get_provider_cache("example", "local_only", "url-key",
                                                         now="2026-12-18T00:01:00+00:00"))
                self.assertIsNone(db.get_provider_cache("example", "external_consented", "url-key",
                                                         now="2028-01-01T00:00:00+00:00"))
            finally:
                db.DB_PATH = old_path


if __name__ == "__main__":
    unittest.main()
