import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

class FeedSnapshotTests(unittest.TestCase):
    def test_openphish_requires_written_permission_before_fetch(self):
        from feeds import build_hosted_snapshot as builder
        with patch.dict("os.environ", {"NEXGUARD_OPENPHISH_WRITTEN_PERMISSION": ""}), \
             patch.object(builder.update_feeds, "_fetch_text_feed") as fetch:
            with self.assertRaisesRegex(ValueError, "written permission"):
                builder.build(["openphish"], "unused.json")
            fetch.assert_not_called()

    def test_mit_feed_snapshot_keeps_source_and_bound(self):
        from feeds import build_hosted_snapshot as builder
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(builder.update_feeds, "_fetch_text_feed",
                          return_value={"https://example.invalid/login"}):
            path = Path(directory) / "snapshot.json"
            self.assertEqual(builder.build(["phishing_database"], path), {"phishing_database": 1})
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("phishing_database", data["sources"])

    def setUp(self):
        from analyzers import feed_snapshot, url_analyzer
        self.feed_snapshot = feed_snapshot
        self.url_analyzer = url_analyzer

    def test_fresh_snapshot_matches_exact_normalized_url_without_network(self):
        feed_snapshot, url_analyzer = self.feed_snapshot, self.url_analyzer
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            url = 'https://example.invalid/login'
            digest = feed_snapshot.fingerprint(url_analyzer.normalize(url))
            path.write_text(json.dumps({'version': 1, 'sources': {'phishtank': {
                'fetched_at': time.time(), 'hashes': [digest]}}}), encoding='utf-8')
            with patch.object(feed_snapshot, 'PATH', str(path)), \
                 patch.object(url_analyzer, 'BLOCKLIST_PATH', str(path.with_name('missing'))):
                self.assertEqual(feed_snapshot.match(url_analyzer.normalize(url)), ['phishtank'])
                self.assertEqual(feed_snapshot.match(url_analyzer.normalize(url + '?other=1')), [])
                self.assertTrue(url_analyzer.blocklist_status()['loaded'])
                result = url_analyzer.analyze_url(url, allow_external_lookups=False)
                self.assertTrue(any(i['type'] == 'known_bad_url' for i in result['indicators']))

    def test_stale_and_malformed_snapshots_are_unavailable(self):
        feed_snapshot = self.feed_snapshot
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            with patch.object(feed_snapshot, 'PATH', str(path)):
                path.write_text(json.dumps({'version': 1, 'sources': {'urlhaus': {
                    'fetched_at': time.time() - 8 * 86400, 'hashes': ['a' * 64]}}}), encoding='utf-8')
                self.assertIsNone(feed_snapshot.load())
                path.write_text('{bad json', encoding='utf-8')
                self.assertIsNone(feed_snapshot.load())
