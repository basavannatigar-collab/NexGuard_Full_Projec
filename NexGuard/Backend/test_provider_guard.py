import unittest
import io
import json
from unittest.mock import Mock
import urllib.error


class Store:
    def __init__(self):
        self.cache = {}
        self.counts = {}

    def get_provider_cache(self, provider, scope, key):
        return self.cache.get((provider, scope, key))

    def put_provider_cache(self, provider, scope, key, value, expires):
        self.cache[provider, scope, key] = value

    def rate_limit_exceeded(self, bucket, key, limit, window):
        count = self.counts.get((bucket, key), 0)
        self.counts[bucket, key] = count + 1
        return count >= limit


class GuardTests(unittest.TestCase):
    def test_url_disclosure_tracks_real_and_cached_requests(self):
        from analyzers import url_analyzer
        with unittest.mock.patch.dict("os.environ", {"GSB_API_KEY": "test", "PHISHTANK_API_KEY": ""}), \
             unittest.mock.patch.object(url_analyzer, "_gsb", return_value={
                 "hits": ["MALWARE"], "cache_seconds": 60}) as gsb, \
             unittest.mock.patch.object(url_analyzer, "_rdap_domain_age", return_value=(None, "", False)):
            blocked = url_analyzer.analyze_url("https://example.invalid/login", True)
            gsb.assert_not_called()
            store = Store()
            first = url_analyzer.analyze_url("https://example.invalid/login", True, store)
            second = url_analyzer.analyze_url("https://example.invalid/login", True, store)
        def provider(report):
            return next(p for p in report["external_lookups"]["provider_results"]
                        if p["provider"] == "safe_browsing")
        self.assertEqual(provider(blocked)["data_sent"], "none")
        self.assertEqual(provider(first)["data_sent"], "url")
        self.assertEqual(provider(second)["data_sent"], "none")
        self.assertTrue(provider(second)["cached"])
        gsb.assert_called_once()

    def test_missing_store_never_calls_provider(self):
        from analyzers.providers import guard
        from analyzers import file_hash_reputation
        callback = Mock()
        with self.assertRaises(guard.LookupStopped) as stopped:
            guard.run("rdap", "example.invalid", callback, None)
        self.assertEqual(stopped.exception.status, "not_run")
        self.assertFalse(stopped.exception.attempted)
        with unittest.mock.patch.object(file_hash_reputation, "_circl", callback), \
             unittest.mock.patch.object(file_hash_reputation, "_malwarebazaar", callback):
            response = file_hash_reputation.lookup_sha256("a" * 64, consent=True)
        callback.assert_not_called()
        self.assertEqual(response["data_sent"], "none")
        self.assertTrue(all(item["data_sent"] == "none" for item in response["provider_results"]))

    def test_safe_browsing_uses_provider_cache_duration(self):
        from analyzers import url_analyzer
        from analyzers.providers import guard
        response = io.BytesIO(json.dumps({"threats": [{"threatTypes": ["MALWARE"]}],
                                          "cacheDuration": "3.5s"}).encode())
        with unittest.mock.patch.object(url_analyzer.urllib.request, "urlopen", return_value=response):
            value = url_analyzer._gsb("https://example.invalid")
        self.assertEqual(value, {"hits": ["MALWARE"], "cache_seconds": 3.5})
        store = Store()
        with unittest.mock.patch.object(guard, "expires", side_effect=lambda seconds: seconds) as expiry:
            guard.run("safe_browsing", "https://example.invalid", lambda: value, store,
                      ttl=lambda item: item["cache_seconds"])
            expiry.assert_called_once_with(3.5)
        self.assertIn(("safe_browsing", "consented_v2",
                       __import__("hashlib").sha256(b"https://example.invalid").hexdigest()), store.cache)

    def test_zero_duration_does_not_cache(self):
        from analyzers.providers import guard
        store = Store()
        guard.run("safe_browsing", "https://example.invalid", lambda: [], store, ttl=lambda _: 0)
        self.assertFalse(store.cache)

    def test_cache_and_inflight_claim(self):
        from analyzers.providers import guard
        store, callback = Store(), Mock(return_value=['MALWARE'])
        self.assertEqual(guard.run('safe_browsing', 'https://example.invalid', callback, store), (['MALWARE'], False))
        self.assertEqual(guard.run('safe_browsing', 'https://example.invalid', callback, store), (['MALWARE'], True))
        callback.assert_called_once()
        store.cache.clear()
        with self.assertRaises(guard.LookupStopped) as stopped:
            guard.run('safe_browsing', 'https://example.invalid', callback, store)
        self.assertEqual(stopped.exception.status, 'not_run')

    def test_timeout_and_rate_limit_do_not_cache_success(self):
        from analyzers.providers import guard
        for error, status in [(TimeoutError(), 'timed_out'),
                              (urllib.error.HTTPError('https://example.invalid', 429, '', {}, None), 'rate_limited')]:
            store = Store()
            with self.assertRaises(guard.LookupStopped) as stopped:
                guard.run('rdap', 'example.invalid', Mock(side_effect=error), store)
            self.assertEqual(stopped.exception.status, status)
            self.assertTrue(all(scope == 'circuit' for _, scope, _ in store.cache))
