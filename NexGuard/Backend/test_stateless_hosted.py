import unittest
from unittest.mock import patch


class StatelessHostedTests(unittest.TestCase):
    def test_url_and_qr_are_local_only_without_database(self):
        import main
        with patch.object(main, 'HOSTED_RUNTIME', True), patch.object(main.db, 'USE_POSTGRES', False), \
             patch.object(main.db, 'save', side_effect=AssertionError('No persistence')), \
             patch.object(main.db, 'rate_limit_exceeded', side_effect=AssertionError('No database')), \
             patch.object(main.url_analyzer, '_rdap_domain_age', side_effect=AssertionError('No external calls')), \
             patch.object(main.reputation, '_lookup', side_effect=AssertionError('No external calls')):
            client = main.app.test_client()
            for route, body in [('/api/scan/url', {'url': 'https://example.invalid', 'allow_external_lookups': True}),
                                ('/api/scan/qr', {'content': 'https://example.invalid', 'allow_external_lookups': True})]:
                response = client.post(route, json=body)
                self.assertEqual(response.status_code, 200, response.get_json())
                self.assertFalse(response.get_json()['history_saved'])
                self.assertFalse(response.get_json()['external_lookups']['consented'])
            response = client.post('/api/scan/qr', json={'content': 'plain text'})
            self.assertEqual(response.status_code, 200)
            self.assertFalse(response.get_json()['history_saved'])
