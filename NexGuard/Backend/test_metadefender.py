"""MetaDefender tests use mocked HTTP only."""
import os
import tempfile
import unittest
import urllib.error
from unittest.mock import Mock, patch

from analyzers.providers import metadefender


class MetaDefenderTests(unittest.TestCase):
    def setUp(self):
        self.file = tempfile.NamedTemporaryFile(delete=False)
        self.file.write(b"test file")
        self.file.close()

    def tearDown(self):
        os.unlink(self.file.name)

    def test_consent_and_configuration_gate_network(self):
        with patch.dict(os.environ, {"METADEFENDER_API_KEY": ""}), patch.object(metadefender, "_request") as request:
            self.assertEqual(metadefender.scan_file(self.file.name)["status"], "skipped_no_consent")
            self.assertEqual(metadefender.scan_file(self.file.name, consent=True)["status"], "not_configured")
            request.assert_not_called()

    def test_completed_scan_and_failed_scan_are_distinct(self):
        with patch.dict(os.environ, {"METADEFENDER_API_KEY": "test-only"}):
            for code, expected in ((0, "no_match"), (1, "match"), (2, "context"), (3, "unknown")):
                with self.subTest(code=code), patch.object(metadefender, "_request", side_effect=[
                    {"data_id": "abcdefgh1234"}, {"scan_results": {
                        "progress_percentage": 100, "total_detected_avs": int(code == 1),
                        "total_avs": 3, "scan_all_result_i": code,
                    }},
                ]):
                    response = metadefender.scan_file(self.file.name, consent=True)
                    self.assertEqual(response["verdict"], expected)
                    self.assertEqual(response["status"], "failed" if code == 3 else "ok")

    def test_rate_limit_and_invalid_identifier_do_not_report_no_match(self):
        error = urllib.error.HTTPError("https://api.metadefender.com", 429, "limited", {}, None)
        with patch.dict(os.environ, {"METADEFENDER_API_KEY": "test-only"}):
            with patch.object(metadefender, "_request", side_effect=error):
                self.assertEqual(metadefender.scan_file(self.file.name, consent=True)["status"], "rate_limited")
            with patch.object(metadefender, "_request", return_value={"data_id": "../other"}) as request:
                self.assertEqual(metadefender.scan_file(self.file.name, consent=True)["status"], "failed")
                self.assertEqual(request.call_count, 1)

    def test_file_cache_requires_consent_and_is_owner_scoped(self):
        store = Mock()
        store.get_provider_cache.return_value = {"status": "ok", "verdict": "no_match", "data_sent": "file"}
        with patch.dict(os.environ, {"METADEFENDER_API_KEY": "test-only"}), \
             patch.object(metadefender, "scan_file") as scan:
            denied = metadefender.scan_file_cached(self.file.name, "a" * 64, "user1", consent=False, store=store)
            self.assertEqual(denied["status"], "skipped_no_consent")
            store.get_provider_cache.assert_not_called()
            cached = metadefender.scan_file_cached(self.file.name, "a" * 64, "user1", consent=True, store=store)
            first_key = store.get_provider_cache.call_args.args[-1]
            metadefender.scan_file_cached(self.file.name, "a" * 64, "user2", consent=True, store=store)
            self.assertNotEqual(first_key, store.get_provider_cache.call_args.args[-1])
            self.assertTrue(cached["cached"])
            self.assertEqual(cached["data_sent"], "none")
            scan.assert_not_called()

    def test_file_budget_and_failure_circuit(self):
        store = Mock()
        store.get_provider_cache.return_value = None
        store.rate_limit_exceeded.side_effect = [False, False, True]
        with patch.dict(os.environ, {"METADEFENDER_API_KEY": "test-only"}), \
             patch.object(metadefender, "scan_file") as scan:
            answer = metadefender.scan_file_cached(self.file.name, "b" * 64, "user", consent=True, store=store)
            self.assertEqual(answer["status"], "quota_exhausted")
            scan.assert_not_called()
            store.rate_limit_exceeded.side_effect = [False, False, False]
            scan.return_value = {"status": "timed_out"}
            answer = metadefender.scan_file_cached(self.file.name, "b" * 64, "user", consent=True, store=store)
            self.assertEqual(answer["status"], "timed_out")
            self.assertEqual(store.put_provider_cache.call_args.args[1:3], ("circuit", "file"))

    def test_poll_retries_transient_errors_only(self):
        error = urllib.error.HTTPError("https://api.metadefender.com", 503, "unavailable", {}, None)
        with patch.object(metadefender, "_request", side_effect=[error, {"ok": True}]) as request, \
             patch.object(metadefender.time, "sleep"):
            self.assertEqual(metadefender._poll_request(Mock(), 4), {"ok": True})
            self.assertEqual(request.call_count, 2)


if __name__ == "__main__":
    unittest.main()
