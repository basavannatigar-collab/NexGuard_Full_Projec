"""Exercise SQLite and an isolated embedded PostgreSQL server.

Install pgembed and psycopg[binary,pool] in a test environment first.
No existing database or external service is contacted.
"""
import os
from pathlib import Path
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import uuid
import re
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_bootstrap  # noqa: F401, isolate application imports from live configuration
import db


def exercise():
    db.init_db()
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec='seconds')
    email = 'parity@example.invalid'
    db.create_pending_registration(email, 'parity_user', 'test-password-hash', 'otp-hash', expiry)
    assert db.get_user(email) is None
    assert not db.verify_pending_registration(email, 'wrong')
    assert db.verify_pending_registration(email, 'otp-hash')
    assert not db.verify_pending_registration(email, 'otp-hash')
    user = db.get_user(email)
    assert user and user['username'] == 'parity_user'
    uid = user['id']
    scan = db.save('parity-scan', 'URL', 'example.invalid', None, None, 'no_detection', 'LOW', 0, '', [], uid)
    assert len(db.list_scans(uid)) == 1 and db.get_scan(scan['scan_id'], uid)
    db.add_feedback(scan['scan_id'], 'URL', 'helpful_report', '', uid)
    db.add_support_message('Test', email, 'Other', 'Synthetic test message')
    assert len(db.list_support_messages()) == 1
    db.create_complaint('NG-PARITY', 'tracking-hash', 'other', None, 'example.invalid',
                        'Synthetic test complaint', None, None, email, uid)
    assert db.get_complaint_for_tracking('NG-PARITY', 'tracking-hash')
    assert db.update_complaint_status('NG-PARITY', 'under_review')
    assert not db.rate_limit_exceeded('parity', 'test', 1)
    assert db.rate_limit_exceeded('parity', 'test', 1)
    db.put_provider_cache('test', 'consented', 'digest', {'status': 'ok'}, expiry)
    assert db.get_provider_cache('test', 'consented', 'digest') == {'status': 'ok'}
    assert db.get_provider_cache('test', 'local', 'digest') is None
    db.create_password_reset_request('email-key', uid, 'reset-hash', expiry)
    assert db.verify_password_reset(email, 'email-key', 'reset-hash')
    assert db.reset_password(email, 'email-key', 'reset-hash', 'new-test-hash')
    db.create_account_delete_otp(uid, 'delete-hash', expiry)
    assert not db.delete_account_with_otp(uid, 'wrong')
    assert db.delete_account_with_otp(uid, 'delete-hash')
    assert db.get_user(email) is None and not db.list_scans(uid)
    assert db.get_complaint_for_tracking('NG-PARITY', 'tracking-hash') is None


def exercise_api():
    """Run actual Flask routes against the currently selected temporary database."""
    import main

    sent = []
    def capture(recipient, subject, text):
        sent.append(text)
        return True

    with patch.dict(main.MAIL_STATUS, {'configured': True}), patch.object(main, 'send_email', capture), \
         patch.object(main, 'notify_operator', return_value=True):
        client = main.app.test_client()
        email = 'api-parity@example.invalid'
        password = 'synthetic-test-password'
        result = client.post('/api/register', json={'username': 'api_parity', 'email': email, 'password': password})
        assert result.status_code == 200 and db.get_user(email) is None
        code = re.search(r'\b[0-9]{6}\b', sent[-1]).group()
        assert client.post('/api/register/verify', json={'email': email, 'otp': code}).status_code == 201
        assert client.get('/api/me').json['user']['email'] == email
        scan = client.post('/api/scan/url', json={'url': 'https://parity.example.invalid/login', 'allow_external_lookups': False})
        assert scan.status_code == 200 and scan.json.get('scan_id')
        assert client.get('/api/scans').json['scans']
        support = client.post('/api/support', json={'name': 'Parity Test', 'email': email, 'topic': 'Other', 'message': 'Synthetic support request'})
        assert support.status_code == 201
        assert client.post('/api/account/delete/request', json={}).status_code == 200
        code = re.search(r'\b[0-9]{6}\b', sent[-1]).group()
        assert client.post('/api/account/delete/confirm', json={'otp': code}).status_code == 200
        assert db.get_user(email) is None


def main():
    import pgembed
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    from scripts import migrate_sqlite_to_postgres
    with tempfile.TemporaryDirectory(prefix='nexguard-parity-') as tmp:
        db.USE_POSTGRES = False
        db.DB_PATH = os.path.join(tmp, 'sqlite.db')
        exercise()
        exercise_api()
        print('SQLite: PASS')
        with pgembed.get_server(Path(tmp) / 'pgdata', cleanup_mode='stop') as server:
            base_uri = server.get_uri()
            db.DATABASE_URL = base_uri
            db.USE_POSTGRES = True
            db._postgres_pool = None
            try:
                exercise()
                exercise_api()
                with ThreadPoolExecutor(max_workers=4) as executor:
                    list(executor.map(lambda _: db.init_db(), range(4)))
                # Reopen the pool to verify state persists across connections.
                db._postgres_pool.close()
                db._postgres_pool = None
                assert db.rate_limit_is_blocked('parity', 'test', 1)
                print('PostgreSQL: PASS (reconnected)')
                db._postgres_pool.close()
                db._postgres_pool = None
                schema = 'parity_' + uuid.uuid4().hex
                with psycopg.connect(base_uri, autocommit=True) as admin:
                    admin.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
                    try:
                        db.DATABASE_URL = make_conninfo(base_uri, options='-c search_path=' + schema)
                        first = migrate_sqlite_to_postgres.migrate(os.path.join(tmp, 'sqlite.db'))
                        second = migrate_sqlite_to_postgres.migrate(os.path.join(tmp, 'sqlite.db'))
                        assert first['support_messages']['copied'] == 2
                        assert second['support_messages']['copied'] == 0
                        assert len(db.list_support_messages()) == 2
                        print('Migration and concurrent initialization: PASS')
                    finally:
                        if db._postgres_pool is not None:
                            db._postgres_pool.close()
                            db._postgres_pool = None
                        admin.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))
            finally:
                if db._postgres_pool is not None:
                    db._postgres_pool.close()
                    db._postgres_pool = None


if __name__ == '__main__':
    main()
