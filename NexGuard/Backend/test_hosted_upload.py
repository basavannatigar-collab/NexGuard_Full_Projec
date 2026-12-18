import os
import tempfile
import unittest
from unittest.mock import patch



class HostedUploadTests(unittest.TestCase):
    def test_oversized_hosted_request_is_rejected_even_without_provider(self):
        import main
        with patch.multiple(main, HOSTED_RUNTIME=True, HOSTED_DISABLE_UPLOADS=True,
                            MAX_MB=4, UPLOAD_UNIT_BYTES=1_000_000):
            with patch.object(main.db, 'USE_POSTGRES', False):
                response = main.app.test_client().post('/api/scan/file',
                    data=b'x' * 4_000_001, content_type='application/octet-stream')
                self.assertEqual(response.status_code, 413)
                self.assertEqual(response.get_json()['error'],
                                 'This deployment supports files up to 4 MB. Run NexGuard locally for larger files.')

    def test_consent_and_body_limit(self):
        import main
        with patch.multiple(main, HOSTED_RUNTIME=True, HOSTED_DISABLE_UPLOADS=False, MAX_MB=4, UPLOAD_UNIT_BYTES=1_000_000), \
             patch.dict(main.app.config, {'MAX_CONTENT_LENGTH': 4_000_000}):
            with main.app.test_request_context('/api/scan/file', method='POST', data=b'x',
                    content_type='application/octet-stream', headers={'X-NexGuard-Filename': 'a.txt'}):
                response, status = main.scan_upload('FILE')
                self.assertEqual(status, 400)
            with main.app.test_request_context('/api/scan/file', method='POST', data=b'x' * 4_000_001,
                    content_type='application/octet-stream', headers={'X-NexGuard-Filename': 'a.txt', 'X-NexGuard-File-Consent': 'true'}):
                from werkzeug.exceptions import RequestEntityTooLarge
                with self.assertRaises(RequestEntityTooLarge):
                    main.scan_upload('FILE')

    def test_failed_scan_removes_temporary_upload(self):
        import main
        with tempfile.TemporaryDirectory() as directory, \
             patch.multiple(main, HOSTED_RUNTIME=True, HOSTED_DISABLE_UPLOADS=False, MAX_MB=4,
                            UPLOAD_UNIT_BYTES=1_000_000, TMP_DIR=directory), \
             patch.object(main, 'fresh_row', return_value=(None, False)), \
             patch.object(main, 'run_engines', side_effect=RuntimeError('test failure')):
            with main.app.test_request_context('/api/scan/file', method='POST', data=b'test',
                    content_type='application/octet-stream', headers={'X-NexGuard-Filename': 'a.txt', 'X-NexGuard-File-Consent': 'true'}):
                with self.assertRaises(RuntimeError):
                    main.scan_upload('FILE')
            self.assertEqual(os.listdir(directory), [])
