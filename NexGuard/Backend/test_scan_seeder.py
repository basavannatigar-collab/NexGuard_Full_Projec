"""Offline checks for the private local history-seeding tool."""
import sys
import tempfile
import unittest
import os
from pathlib import Path
from unittest.mock import patch

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_bootstrap  # noqa: F401, before importing application modules
from scripts import seed_scan_history

sys.path.insert(0, str(Path(__file__).resolve().parent))
import main


class ScanSeederTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="nexguard-seeder-runtime-")
        cls.saved_env = {key: os.environ.get(key) for key in (
            "NEXGUARD_DB", "NEXGUARD_BLOCKLIST", "NEXGUARD_PERSISTENCE_MODE",
            "NEXGUARD_DEPLOYMENT_MODE", "SMTP_USER", "SMTP_APP", "GSB_API_KEY",
            "PHISHTANK_API_KEY", "VERCEL", "EMAIL_PROVIDER",
        )}
        cls.saved_db_path = main.db.DB_PATH
        cls.saved_use_postgres = main.db.USE_POSTGRES
        cls.saved_hosted_db = main.db.HOSTED_RUNTIME
        cls.saved_main_hosted = main.HOSTED_RUNTIME
        cls.saved_persistence_mode = main.PERSISTENCE_MODE
        cls.saved_blocklist_path = main.url_analyzer.BLOCKLIST_PATH
        cls.saved_url_feed = seed_scan_history.URL_FEED

        runtime_db = Path(cls.temp_dir.name) / "seeder.sqlite3"
        feed_path = Path(cls.temp_dir.name) / "blocklist.txt"
        feed_path.write_text("".join(
            f"http://seed-threat-{index}.example.invalid/malware/sample\n" for index in range(20)
        ), encoding="utf-8")
        os.environ.update({
            "NEXGUARD_DB": str(runtime_db),
            "NEXGUARD_BLOCKLIST": str(feed_path),
            "NEXGUARD_PERSISTENCE_MODE": "sqlite_local",
            "NEXGUARD_DEPLOYMENT_MODE": "local_backend",
            "SMTP_USER": "",
            "SMTP_APP": "",
            "GSB_API_KEY": "",
            "PHISHTANK_API_KEY": "",
            "VERCEL": "",
            "EMAIL_PROVIDER": "",
        })
        main.db.DB_PATH = str(runtime_db)
        main.db.USE_POSTGRES = False
        main.db.HOSTED_RUNTIME = False
        main.HOSTED_RUNTIME = False
        main.PERSISTENCE_MODE = "sqlite_local"
        main.url_analyzer.BLOCKLIST_PATH = str(feed_path)
        main.url_analyzer._bl.update(mtime=None, hosts=set(), urls=set())
        seed_scan_history.URL_FEED = feed_path
        main.db.init_db()

    @classmethod
    def tearDownClass(cls):
        main.db.DB_PATH = cls.saved_db_path
        main.db.USE_POSTGRES = cls.saved_use_postgres
        main.db.HOSTED_RUNTIME = cls.saved_hosted_db
        main.HOSTED_RUNTIME = cls.saved_main_hosted
        main.PERSISTENCE_MODE = cls.saved_persistence_mode
        main.url_analyzer.BLOCKLIST_PATH = cls.saved_blocklist_path
        main.url_analyzer._bl.update(mtime=None, hosts=set(), urls=set())
        seed_scan_history.URL_FEED = cls.saved_url_feed
        for key, value in cls.saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        cls.temp_dir.cleanup()

    def test_plan_has_required_unique_categories_and_malformed_rejects(self):
        accepted, malformed = seed_scan_history.build_url_cases("unit-test")
        urls = [url for _, url in accepted]
        self.assertEqual(len(accepted), 110)
        self.assertEqual(len(set(urls)), 110)
        self.assertEqual(len(malformed), 10)
        category_counts = {category: sum(1 for item_category, _ in accepted if item_category == category)
                           for category, _ in accepted}
        self.assertEqual(category_counts["Local feed match"], 20)
        self.assertEqual(category_counts["Legitimate control"], 20)
        self.assertEqual(category_counts["Phishing wording"], 20)
        self.assertEqual(category_counts["Punycode / IDN"], 10)
        for category, url in accepted:
            if category == "Local feed match":
                self.assertTrue(seed_scan_history._valid_scannable_url(url.split("?ngseed=", 1)[0]))

    def test_only_loopback_server_is_allowed(self):
        self.assertEqual(seed_scan_history.require_local_base("http://127.0.0.1:8000/"), "http://127.0.0.1:8000")
        for address in ("https://example.com", "http://example.com", "http://127.0.0.1:8000/path",
                        "http://user:pass@127.0.0.1:8000", "http://127.0.0.1:8000/?token=x"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                seed_scan_history.require_local_base(address)

    def test_fixture_builders_make_distinct_safe_files_and_ten_qr_images(self):
        files = seed_scan_history.build_safe_files("fixture-test")
        self.assertGreaterEqual(len(files), 10)
        self.assertEqual(len({payload for _, payload in files}), len(files))
        names = {name for name, _ in files}
        self.assertTrue(any(name.endswith(".docm") for name in names))
        self.assertTrue(any(name.endswith(".pdf.exe") for name in names))
        with tempfile.TemporaryDirectory() as directory:
            qr_images = seed_scan_history.build_qr_images("fixture-test", Path(directory))
            self.assertEqual(len(qr_images), 10)
            for _, path in qr_images:
                with Image.open(path) as image:
                    image.verify()

    def test_exact_seed_urls_pass_offline_scanner_expectations(self):
        accepted, malformed = seed_scan_history.build_url_cases("preflight-test")
        client = main.app.test_client()
        for index, (category, url) in enumerate(accepted):
            remote = f"127.1.{(index // 250) % 250}.{(index % 250) + 1}"
            with self.subTest(category=category, index=index), \
                    patch("main.url_analyzer.urllib.request.urlopen", side_effect=AssertionError("external lookup attempted")):
                response = client.post("/api/scan/url", json={"url": url, "allow_external_lookups": False},
                                       environ_base={"REMOTE_ADDR": remote})
                self.assertEqual(response.status_code, 200, response.get_json())
                result = response.get_json()
                if category == "Local feed match":
                    self.assertEqual(result["risk_level"], "CRITICAL")
                    self.assertEqual(result["status"], "threat_detected")
                elif category == "Legitimate control":
                    self.assertNotIn(result["risk_level"], ("HIGH", "CRITICAL"))
                else:
                    # Input labels describe the synthetic test case; they are
                    # not a promise that every heuristic detects it.
                    self.assertIn(result["status"], ("completed", "no_detection", "inconclusive", "threat_detected"))
        for index, (category, url) in enumerate(malformed):
            remote = f"127.2.{(index // 250) % 250}.{(index % 250) + 1}"
            response = client.post("/api/scan/url", json={"url": url, "allow_external_lookups": False},
                                   environ_base={"REMOTE_ADDR": remote})
            self.assertEqual(response.status_code, 400, category)


if __name__ == "__main__":
    unittest.main()
