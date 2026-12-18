"""Focused, offline tests for bounded threat-feed refresh parsing."""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent / "feeds"))
import update_feeds


class FeedUpdaterTests(unittest.TestCase):
    def test_urlhaus_recent_feed_uses_auth_header_and_filters_urls(self):
        response = io.BytesIO(json.dumps({
            "query_status": "ok",
            "urls": [
                {"url": "https://malware.invalid/payload"},
                {"url": "javascript:alert(1)"},
                {"not_url": "https://missing.invalid/field"},
            ],
        }).encode())
        opener = Mock(return_value=response)

        urls = update_feeds._fetch_urlhaus("mock-auth-key", opener=opener)

        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, update_feeds.URLHAUS_RECENT_URL)
        self.assertEqual(request.get_header("Auth-key"), "mock-auth-key")
        self.assertEqual(urls, {"https://malware.invalid/payload"})

    def test_urlhaus_is_skipped_without_auth_key(self):
        opener = Mock()
        with self.assertRaisesRegex(RuntimeError, "no ABUSECH_AUTH_KEY"):
            update_feeds._fetch_urlhaus("", opener=opener)
        opener.assert_not_called()

    def test_feed_reader_rejects_oversized_response(self):
        with self.assertRaisesRegex(ValueError, "size limit"):
            update_feeds._read_bounded(io.BytesIO(b"12345"), 4)

    def test_refresh_does_not_replace_feed_when_every_source_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "blocklist.txt"
            output.write_text("existing-feed\n", encoding="utf-8")
            opener = Mock(side_effect=OSError("offline"))
            with self.assertRaisesRegex(RuntimeError, "NOT changed"):
                update_feeds.refresh(opener=opener, output_path=str(output), auth_key="")
            self.assertEqual(output.read_text(encoding="utf-8"), "existing-feed\n")


if __name__ == "__main__":
    unittest.main()
