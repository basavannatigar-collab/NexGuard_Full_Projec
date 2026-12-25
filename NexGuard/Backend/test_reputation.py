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

    def test_provider_summaries_include_real_detection_details(self):
        with patch.dict(os.environ, {'VIRUSTOTAL_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            http.return_value = {
                'data': {
                    'attributes': {
                        'last_analysis_stats': {'malicious': 2, 'suspicious': 1, 'harmless': 10},
                        'popular_threat_classification': {'suggested_threat_label': 'trojan.test/eicar'},
                        'last_analysis_results': {
                            'Microsoft': {'category': 'malicious', 'result': 'Virus:DOS/EICAR_Test_File'},
                            'Kaspersky': {'category': 'malicious', 'result': 'EICAR-Test-File'},
                            'CleanAV': {'category': 'harmless', 'result': None},
                        },
                    }
                }
            }
            vt = reputation.lookup('virustotal', 'd' * 64, consent=True, store=Store())
            self.assertEqual(vt['verdict'], 'match')
            self.assertIn('2/13', vt['summary'])
            self.assertIn('1 suspicious', vt['summary'])
            self.assertIn('trojan.test/eicar', vt['summary'])
            self.assertIn('Microsoft (Virus:DOS/EICAR_Test_File)', vt['summary'])
            self.assertNotIn('CleanAV', vt['summary'])
            self.assertEqual(vt['details']['threat_label'], 'trojan.test/eicar')
            self.assertEqual(vt['details']['counts']['malicious'], 2)
            self.assertEqual(len(vt['details']['flagged']), 2)
            self.assertEqual(vt['details']['flagged'][0]['engine'], 'Kaspersky')

        with patch.dict(os.environ, {'METADEFENDER_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            http.return_value = {
                'scan_results': {
                    'progress_percentage': 100,
                    'total_avs': 30,
                    'total_detected_avs': 2,
                    'scan_all_result_i': 1,
                    'scan_details': {
                        'Avira': {'threat_found': 'Eicar-Test-Signature'},
                        'ESET': {'threat_found': ''},
                    },
                }
            }
            mh = reputation.lookup('meta_hash', 'e' * 64, consent=True, store=Store())
            self.assertEqual(mh['verdict'], 'match')
            self.assertIn('2/30', mh['summary'])
            self.assertIn('Avira (Eicar-Test-Signature)', mh['summary'])

        with patch.dict(os.environ, {'METADEFENDER_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            http.return_value = {
                'threat_name': 'PUA/Unknown',
                'malware_family': 'Unknown',
                'malware_type': ['pua'],
                'scan_results': {
                    'total_avs': 1,
                    'total_detected_avs': 1,
                    'scan_all_result_i': 1,
                    'scan_details': {},
                }
            }
            mh2 = reputation.lookup('meta_hash', 'f' * 64, consent=True, store=Store())
            self.assertEqual(mh2['verdict'], 'match')
            self.assertIn('1/1', mh2['summary'])
            self.assertIn('PUA/Unknown', mh2['summary'])
            self.assertIn('Type: pua', mh2['summary'])

        with patch.dict(os.environ, {'HYBRID_ANALYSIS_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            http.return_value = {'sha256s': ['1' * 64], 'reports': []}
            ha = reputation.lookup('hybrid_hash', '1' * 64, consent=True, store=Store())
            self.assertEqual(ha['status'], 'ok')
            self.assertEqual(ha['verdict'], 'no_match')
            self.assertIn('no historical report', ha['summary'])
            self.assertIn('?hash=' + '1' * 64, http.call_args[0][0])

        with patch.dict(os.environ, {'GOOGLE_WEB_RISK_API_KEY': 'test'}), patch.object(reputation, 'request_json') as http:
            http.return_value = {'threat': {'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING']}}
            wr = reputation.lookup('web_risk', 'https://example.invalid', consent=True, store=Store())
            self.assertEqual(wr['verdict'], 'match')
            self.assertIn('malware', wr['summary'])
            self.assertIn('social engineering', wr['summary'])
