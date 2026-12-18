import os
import unittest
import urllib.error
from unittest.mock import patch

from analyzers.providers import reputation


class Store:
    def __init__(self):
        self.cache = {}
        self.claims = set()

    def get_provider_cache(self, provider, scope, key):
        return self.cache.get((provider, scope, key))

    def put_provider_cache(self, provider, scope, key, payload, expires):
        self.cache[provider, scope, key] = payload

    def rate_limit_exceeded(self, bucket, key, limit, window):
        if bucket.startswith('provider_claim'):
            claim = (bucket, key)
            if claim in self.claims:
                return True
            self.claims.add(claim)
        return False


class ReputationTests(unittest.TestCase):
    def test_no_consent_or_key_never_requests_network(self):
        with patch.dict(os.environ, {'VIRUSTOTAL_API_KEY': ''}), patch.object(reputation, 'request_json') as http:
            store = Store()
            self.assertEqual(reputation.lookup('virustotal', 'a'*64, consent=False, store=store)['status'], 'skipped_no_consent')
            self.assertEqual(reputation.lookup('virustotal', 'a'*64, consent=True, store=store)['status'], 'not_configured')
            http.assert_not_called()

    def test_hash_cache_and_failure_are_distinct(self):
        with patch.dict(os.environ, {'VIRUSTOTAL_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            store = Store()
            http.return_value = {'data': {'attributes': {'last_analysis_stats': {'malicious': 1, 'harmless': 2}}}}
            first = reputation.lookup('virustotal', 'a'*64, consent=True, store=store)
            second = reputation.lookup('virustotal', 'a'*64, consent=True, store=store)
            self.assertEqual(first['verdict'], 'match')
            self.assertTrue(second['cached'])
            self.assertEqual(second['data_sent'], 'none')
            self.assertEqual(http.call_count, 1)
            http.side_effect = urllib.error.HTTPError('https://example.invalid', 429, 'limited', {}, None)
            failure = reputation.lookup('virustotal', 'b'*64, consent=True, store=store)
            self.assertEqual(failure['status'], 'rate_limited')
            self.assertEqual(failure['verdict'], 'unknown')
            paused = reputation.lookup('virustotal', 'c'*64, consent=True, store=store)
            self.assertEqual(paused['status'], 'failed')

    def test_timeout_and_budget_never_become_no_match(self):
        with patch.dict(os.environ, {'GOOGLE_WEB_RISK_API_KEY': 'test'}), patch.object(reputation, '_lookup', side_effect=TimeoutError):
            response = reputation.lookup('web_risk', 'https://example.invalid', consent=True, store=Store())
            self.assertEqual(response['status'], 'timed_out')
            self.assertEqual(response['verdict'], 'unknown')
