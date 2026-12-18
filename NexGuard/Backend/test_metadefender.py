"""MetaDefender tests use mocked HTTP only."""
import os
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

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
            for code, expected in ((0, "no_match"), (1, "match"), (2, "match"), (3, "unknown")):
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


if __name__ == "__main__":
    unittest.main()
