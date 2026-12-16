"""Tests for NexGuard improvements (items 1-7):
1. Specific inconclusive reasons and next actions
2. Engine status and scan coverage
3. Structured errors and diagnostics IDs
4. Clear partial-result wording
5. Visual 'Why this result?' breakdown
6. QR code decoding and URL-pipeline reuse
7. Feedback quality dashboard (isolated from scan verdicts)
8. Frontend integration hooks
"""
import io
import json
import os
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from unittest.mock import patch

from PIL import Image
import qrcode

TEST_TMP = tempfile.mkdtemp()
os.environ["NEXGUARD_DB"] = os.path.join(TEST_TMP, "improvements.db")
os.environ["NEXGUARD_BLOCKLIST"] = os.path.join(TEST_TMP, "blocklist.txt")
os.environ["DEBUG"] = "1"
open(os.environ["NEXGUARD_BLOCKLIST"], "w").close()

import main  # noqa: E402
import db  # noqa: E402


def make_qr_png(content: str) -> bytes:
    img = qrcode.make(content)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class NexGuardImprovementsTest(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()
        main.clear_rate_limits()
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("")

    def test_structured_error_and_diagnostics_id(self):
        resp = self.client.post("/api/scan/url", json={"url": "ftp://invalid.example"})
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("error", data)
        self.assertEqual(data.get("error_code"), "INVALID_URL")
        self.assertTrue(str(data.get("diagnostics_id", "")).startswith("NGD-"))
        self.assertTrue(data.get("next_action"))

    def test_url_inconclusive_reason_and_coverage(self):
        if os.path.exists(os.environ["NEXGUARD_BLOCKLIST"]):
            os.remove(os.environ["NEXGUARD_BLOCKLIST"])
        resp = self.client.post("/api/scan/url", json={"url": "https://example-clean-test.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "inconclusive")
        self.assertEqual(data["inconclusive_reason"], "MISSING_THREAT_FEED")
        self.assertTrue(data["partial_result"])
        self.assertIn("of", data["coverage"]["summary"])
        self.assertTrue(len(data["next_actions"]) >= 1)
        self.assertTrue(str(data.get("diagnostics_id", "")).startswith("NGD-"))
        step_ids = [s["id"] for s in data["pipeline_steps"]]
        self.assertEqual(
            step_ids,
            [
                "url_parsing",
                "feature_extraction",
                "domain_lookalike",
                "https_domain_age",
                "threat_feed",
                "model_prediction",
                "final_verdict",
            ],
        )
        # URL with heuristic warnings while blocklist is missing stays inconclusive AND preserves risk_level/score
        susp_resp = self.client.post("/api/scan/url", json={"url": "http://192.168.1.99/login"}).get_json()
        self.assertEqual(susp_resp["status"], "inconclusive")
        self.assertEqual(susp_resp["risk_level"], "MEDIUM")
        self.assertIsNotNone(susp_resp["risk_score"])
        self.assertTrue(len(susp_resp["indicators"]) >= 1)
        susp_again = self.client.post("/api/scan/url", json={"url": "http://192.168.1.99/login"}).get_json()
        self.assertFalse(susp_again["already_scanned"])

    def test_file_engine_timeout_and_partial_result(self):
        with patch.object(
            main.clam_scan,
            "clam_scan",
            return_value={
                "indicators": [],
                "error": "ClamAV scan timed out.",
                "ran": False,
                "engine_status": "timed_out",
                "timed_out": True,
            },
        ):
            resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"%PDF-1.4\nhello world"), "sample_timeout.pdf")},
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "scan_error")
        self.assertEqual(data["inconclusive_reason"], "ENGINE_TIMEOUT")
        self.assertTrue(data["partial_result"])
        self.assertEqual(data["coverage"]["completed"], 2)
        self.assertEqual(data["coverage"]["total"], 3)
        self.assertEqual(data["coverage"]["summary"], "2 of 3 checks completed")
        clam_engine = next(e for e in data["coverage"]["engines"] if e["id"] == "clamav")
        self.assertEqual(clam_engine["status"], "timed_out")

    def test_why_breakdown_fields_present(self):
        resp = self.client.post("/api/scan/url", json={"url": "http://192.168.1.50/login"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        findings = data["why_breakdown"]["findings"]
        self.assertTrue(len(findings) >= 1)
        first = findings[0]
        self.assertIn("evidence", first)
        self.assertIn("source", first)
        self.assertIn("confidence", first)
        self.assertIn("score_contribution", first)

    def test_qr_url_reuses_url_pipeline(self):
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("http://phish-qr-test.example/login\n")
        qr_bytes = make_qr_png("http://phish-qr-test.example/login")
        resp = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(qr_bytes), "phish_qr.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "threat_detected")
        self.assertEqual(data["risk_level"], "CRITICAL")
        self.assertEqual(data["target_type"], "URL")
        self.assertEqual(data["qr_info"]["content_type"], "url")
        self.assertTrue(data["qr_info"]["is_url"])
        self.assertEqual(data["qr_info"]["decoded_content"], "http://phish-qr-test.example/login")
        self.assertEqual(len(data["pipeline_steps"]), 7)
        threat_step = next(s for s in data["pipeline_steps"] if s["id"] == "threat_feed")
        self.assertEqual(threat_step["status"], "warning_found")

    def test_qr_non_url_not_sent_to_url_scanner(self):
        qr_bytes = make_qr_png("WIFI:T:WPA;S:CafeGuest;P:secret123;;")
        resp = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(qr_bytes), "wifi_qr.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "qr_non_url")
        self.assertEqual(data["qr_info"]["content_type"], "wifi")
        self.assertFalse(data["qr_info"]["is_url"])
        self.assertEqual(data["pipeline_steps"], [])
        self.assertTrue(data["partial_result"])
        non_url_cov = {e["id"]: e for e in data["coverage"]["engines"]}
        self.assertEqual(non_url_cov["qr_decoder"]["status"], "completed")
        self.assertEqual(non_url_cov["url_pipeline"]["status"], "not_run")

    def test_qr_error_cases(self):
        # Blank image -> QR_NOT_FOUND
        blank = Image.new("RGB", (200, 200), color="white")
        blank_buf = io.BytesIO()
        blank.save(blank_buf, format="PNG")
        resp_blank = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(blank_buf.getvalue()), "blank.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_blank.status_code, 422)
        self.assertEqual(resp_blank.get_json()["error_code"], "QR_NOT_FOUND")
        self.assertTrue(resp_blank.get_json().get("next_actions"))

        # Corrupt image -> QR_UNREADABLE_IMAGE
        resp_corrupt = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(b"not-an-image"), "corrupt.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_corrupt.status_code, 422)
        self.assertEqual(resp_corrupt.get_json()["error_code"], "QR_UNREADABLE_IMAGE")

        # Multiple QR codes in one image -> QR_MULTIPLE_CODES
        qr1 = qrcode.make("https://one.example").convert("RGB")
        qr2 = qrcode.make("https://two.example").convert("RGB")
        combo = Image.new("RGB", (qr1.width + qr2.width + 60, max(qr1.height, qr2.height) + 40), "white")
        combo.paste(qr1, (20, 20))
        combo.paste(qr2, (qr1.width + 40, 20))
        combo_buf = io.BytesIO()
        combo.save(combo_buf, format="PNG")
        resp_multi = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(combo_buf.getvalue()), "multi.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_multi.status_code, 422)
        self.assertEqual(resp_multi.get_json()["error_code"], "QR_MULTIPLE_CODES")

    def test_feedback_dashboard_isolated_from_verdicts(self):
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("http://bad-feedback-test.example/a\n")
        scan = self.client.post("/api/scan/url", json={"url": "http://bad-feedback-test.example/a"}).get_json()
        fb_resp = self.client.post(
            "/api/feedback",
            json={
                "scan_id": scan["scan_id"],
                "target_type": "URL",
                "category": "false_positive",
                "comment": "Looks safe to me",
            },
        )
        self.assertEqual(fb_resp.status_code, 201)
        # Re-query scan: verdict MUST NOT have changed
        scan_after = self.client.post("/api/scan/url", json={"url": "http://bad-feedback-test.example/a"}).get_json()
        self.assertEqual(scan_after["status"], "threat_detected")
        self.assertEqual(scan_after["risk_level"], "CRITICAL")

        summary = self.client.get("/api/feedback/summary").get_json()
        self.assertGreaterEqual(summary["total"], 1)
        fp = next(c for c in summary["categories"] if c["category"] == "false_positive")
        self.assertGreaterEqual(fp["count"], 1)

    def test_cors_credentials_and_config_js(self):
        cfg = self.client.get("/config.js")
        self.assertEqual(cfg.status_code, 200)
        self.assertIn("window.NEXGUARD_API = location.origin", cfg.get_data(as_text=True))

        # Cross-origin is opt-in: disallowed when ALLOWED_ORIGIN is unset
        no_cors = self.client.get("/api/health", headers={"Origin": "http://127.0.0.1:5500"})
        self.assertIsNone(no_cors.headers.get("Access-Control-Allow-Origin"))

        with patch.object(main, "ALLOWED_ORIGIN", "http://127.0.0.1:5500"):
            cors_resp = self.client.get("/api/health", headers={"Origin": "http://127.0.0.1:5500"})
            self.assertEqual(cors_resp.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5500")
            self.assertEqual(cors_resp.headers.get("Access-Control-Allow-Credentials"), "true")
            self.assertIn("DELETE", cors_resp.headers.get("Access-Control-Allow-Methods", ""))

    def test_archive_traversal_and_office_macro_checks(self):
        # Archive with path-traversal member
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("../../evil.txt", b"payload")
        resp = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(zip_buf.getvalue()), "bad_path.zip")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn(data["risk_level"], ("MEDIUM", "HIGH"))
        self.assertTrue(any(i["type"] == "suspicious_archive" for i in data["indicators"]))

        # OOXML document with vbaProject.bin containing AutoOpen
        xlsm_buf = io.BytesIO()
        with zipfile.ZipFile(xlsm_buf, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("xl/vbaProject.bin", b"dummy AutoOpen WScript.Shell macro")
        resp_macro = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(xlsm_buf.getvalue()), "sheet_with_macro.xlsm")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_macro.status_code, 200)
        macro_data = resp_macro.get_json()
        self.assertTrue(any(i["type"] == "office_macro" for i in macro_data["indicators"]))
        self.assertIn(macro_data["risk_level"], ("MEDIUM", "HIGH"))
        macro_eng = next(e for e in macro_data["coverage"]["engines"] if e["id"] == "office_macro")
        self.assertEqual(macro_eng["status"], "warning_found")
        arch_eng = next(e for e in macro_data["coverage"]["engines"] if e["id"] == "archive_inspection")
        self.assertEqual(arch_eng["status"], "completed")

    def test_bounded_archive_skips_deep_scans_and_handles_formats(self):
        # 1. Entry count exceeded -> archive_inspection warning_found, clamav & yara skipped (not_run)
        many_buf = io.BytesIO()
        with zipfile.ZipFile(many_buf, "w") as zf:
            for idx in range(5):
                zf.writestr(f"f{idx}.txt", b"hello")
        with patch.dict(os.environ, {"ARCHIVE_MAX_ENTRIES": "2"}), \
             patch("main.clam_scan.clam_scan") as m_clam, \
             patch("main.yara_scan.yara_scan") as m_yara:
            resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(many_buf.getvalue()), "many.zip")},
                content_type="multipart/form-data",
            ).get_json()
            m_clam.assert_not_called()
            m_yara.assert_not_called()
        engs = {e["id"]: e for e in resp["coverage"]["engines"]}
        self.assertEqual(engs["archive_inspection"]["status"], "warning_found")
        self.assertEqual(engs["clamav"]["status"], "not_run")
        self.assertEqual(engs["yara"]["status"], "not_run")
        self.assertTrue(any(i["type"] == "suspicious_archive" for i in resp["indicators"]))

        # 2. High compression ratio -> stopped safely
        bomb_buf = io.BytesIO()
        with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.txt", b"0" * 50000)
        with patch.dict(os.environ, {"ARCHIVE_MAX_RATIO": "2"}), \
             patch("analyzers.file_analyzer.ARCHIVE_RATIO_MIN_BYTES", 1024):
            bomb_resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(bomb_buf.getvalue()), "ratio_bomb.zip")},
                content_type="multipart/form-data",
            ).get_json()
        bomb_engs = {e["id"]: e for e in bomb_resp["coverage"]["engines"]}
        self.assertEqual(bomb_engs["archive_inspection"]["status"], "warning_found")
        self.assertEqual(bomb_engs["clamav"]["status"], "not_run")

        # 3. Nested depth exceeded
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w") as zf:
            zf.writestr("inner.txt", b"ok")
        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w") as zf:
            zf.writestr("nested.zip", inner_buf.getvalue())
        with patch.dict(os.environ, {"ARCHIVE_MAX_DEPTH": "1"}):
            depth_resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(outer_buf.getvalue()), "nested_depth.zip")},
                content_type="multipart/form-data",
            ).get_json()
        self.assertEqual(
            next(e["status"] for e in depth_resp["coverage"]["engines"] if e["id"] == "archive_inspection"),
            "warning_found",
        )

        # 4. Timeout during archive inspection -> timed_out + skips deep scans
        ok_buf = io.BytesIO()
        with zipfile.ZipFile(ok_buf, "w") as zf:
            zf.writestr("a.txt", b"123")
        with patch.dict(os.environ, {"ARCHIVE_SCAN_SECONDS": "-1"}):
            to_resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(ok_buf.getvalue()), "slow_archive.zip")},
                content_type="multipart/form-data",
            ).get_json()
        to_engs = {e["id"]: e for e in to_resp["coverage"]["engines"]}
        self.assertEqual(to_engs["archive_inspection"]["status"], "timed_out")
        self.assertEqual(to_engs["clamav"]["status"], "not_run")

        # 5. TAR path traversal in .tar.gz
        tgz_buf = io.BytesIO()
        with tarfile.open(fileobj=tgz_buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("../../evil.sh")
            payload = b"echo hi"
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        tgz_resp = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(tgz_buf.getvalue()), "bad_tar.tar.gz")},
            content_type="multipart/form-data",
        ).get_json()
        self.assertTrue(any(i["type"] == "suspicious_archive" for i in tgz_resp["indicators"]))
        self.assertEqual(
            next(e["status"] for e in tgz_resp["coverage"]["engines"] if e["id"] == "archive_inspection"),
            "warning_found",
        )

        # 6. Unsupported .rar -> unavailable, Malformed .zip -> failed
        rar_resp = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(b"Rar!\x1a\x07\x00dummy"), "sample.rar")},
            content_type="multipart/form-data",
        ).get_json()
        self.assertEqual(
            next(e["status"] for e in rar_resp["coverage"]["engines"] if e["id"] == "archive_inspection"),
            "unavailable",
        )
        badzip_resp = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(b"not-a-valid-zip-stream"), "broken.zip")},
            content_type="multipart/form-data",
        ).get_json()
        self.assertEqual(
            next(e["status"] for e in badzip_resp["coverage"]["engines"] if e["id"] == "archive_inspection"),
            "failed",
        )

    def test_office_macro_unavailable_and_failed_states(self):
        # Legacy .doc without oletools -> office_macro unavailable (never completed)
        with patch("analyzers.file_analyzer.OLETOOLS_AVAILABLE", False):
            doc_resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1dummy-ole-doc"), "legacy.doc")},
                content_type="multipart/form-data",
            ).get_json()
        engs = {e["id"]: e for e in doc_resp["coverage"]["engines"]}
        self.assertEqual(engs["office_macro"]["status"], "unavailable")

        # Parser error when oletools raises -> failed
        def boom_parser(*args, **kwargs):
            raise RuntimeError("corrupt OLE stream")

        with patch("analyzers.file_analyzer.OLETOOLS_AVAILABLE", True), \
             patch("analyzers.file_analyzer.VBA_Parser", side_effect=boom_parser):
            fail_resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1broken-ole-doc"), "corrupt.doc")},
                content_type="multipart/form-data",
            ).get_json()
        fail_engs = {e["id"]: e for e in fail_resp["coverage"]["engines"]}
        self.assertEqual(fail_engs["office_macro"]["status"], "failed")

    def test_apk_manifest_exported_components_and_debuggable(self):
        ns = "http://schemas.android.com/apk/res/android"
        manifest_xml = ET.fromstring(f"""
        <manifest xmlns:android="{ns}" package="com.example.testapp">
          <application android:debuggable="true">
            <activity android:name=".MainActivity">
              <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
            </activity>
            <activity-alias android:name=".AliasActivity" android:exported="true"/>
            <activity android:name=".PrivateActivity" android:exported="false"/>
            <service android:name=".BgService" android:exported="true"/>
            <receiver android:name=".SmsReceiver">
              <intent-filter><action android:name="android.provider.Telephony.SMS_RECEIVED"/></intent-filter>
            </receiver>
            <provider android:name=".OpenProvider" android:exported="true"/>
          </application>
        </manifest>
        """)

        class FakeAPK:
            def __init__(self, _path):
                pass
            def get_permissions(self):
                return ["android.permission.CAMERA"]
            def get_package(self):
                return "com.example.testapp"
            def get_app_name(self):
                return "TestApp"
            def get_androidversion_name(self):
                return "1.0"
            def get_androidversion_code(self):
                return "1"
            def get_min_sdk_version(self):
                return "24"
            def get_target_sdk_version(self):
                return "34"
            def get_certificates_der_v3(self):
                return []
            def get_certificates_der_v2(self):
                return []
            def get_certificates_der_v1(self):
                return []
            def get_android_manifest_xml(self):
                return manifest_xml

        apk_buf = io.BytesIO()
        with zipfile.ZipFile(apk_buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"stub")
        with patch("analyzers.apk_analyzer.AVAILABLE", True), \
             patch("analyzers.apk_analyzer.APK", FakeAPK):
            apk_resp = self.client.post(
                "/api/scan/apk",
                data={"file": (io.BytesIO(apk_buf.getvalue()), "exported_debug.apk")},
                content_type="multipart/form-data",
            ).get_json()
        meta = apk_resp["apk_info"]
        self.assertTrue(meta["manifest_parsed"])
        self.assertTrue(meta["debuggable"])
        self.assertEqual(meta["exported_activities"], 2)
        self.assertEqual(meta["exported_services"], 1)
        self.assertEqual(meta["exported_receivers"], 1)
        self.assertEqual(meta["exported_providers"], 1)
        self.assertEqual(meta["exported_total"], 5)
        titles = [i["title"] for i in apk_resp["indicators"]]
        self.assertIn("APK is marked debuggable", titles)
        self.assertIn("APK exposes exported ContentProvider(s)", titles)

    def test_qr_no_cache_bleed_and_rdap_consent(self):
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("https://clean-qr-bleed-test.example/other\n")
        qr_bytes = make_qr_png("https://clean-qr-bleed-test.example/landing")
        qr_resp = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(qr_bytes), "qr.png")},
            content_type="multipart/form-data",
        ).get_json()
        self.assertIn("qr_info", qr_resp)
        qr_engine = next(e for e in qr_resp["coverage"]["engines"] if e["id"] == "qr_decoder")
        self.assertEqual(qr_engine["status"], "completed")
        self.assertEqual(qr_engine["scope"], "local")
        domain_age = next(e for e in qr_resp["coverage"]["engines"] if e["id"] == "domain_age")
        self.assertEqual(domain_age["status"], "not_run")
        self.assertEqual(domain_age["scope"], "external")

        # Direct URL scan of same URL must NOT inherit qr_info from cache
        url_resp = self.client.post(
            "/api/scan/url",
            json={"url": "https://clean-qr-bleed-test.example/landing"},
        ).get_json()
        self.assertNotIn("qr_info", url_resp)
        self.assertFalse(any(e["id"] == "qr_decoder" for e in url_resp["coverage"]["engines"]))

        # Consented RDAP newly registered domain (< 30 days)
        class FakeResp:
            def __init__(self, payload):
                self._raw = json.dumps(payload).encode("utf-8")
            def read(self):
                return self._raw
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        from datetime import datetime, timedelta, timezone
        recent_iso = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
        with patch("analyzers.url_analyzer.urllib.request.urlopen",
                   return_value=FakeResp({"events": [{"eventAction": "registration", "eventDate": recent_iso}]})):
            rdap_resp = self.client.post(
                "/api/scan/url",
                json={"url": "https://fresh-rdap-test.example/login", "allow_external_lookups": True},
            ).get_json()
        age_engine = next(e for e in rdap_resp["coverage"]["engines"] if e["id"] == "domain_age")
        self.assertEqual(age_engine["status"], "warning_found")
        self.assertTrue(any(i["title"] == "Newly registered domain" for i in rdap_resp["indicators"]))

    def test_complaint_secret_block_delete_and_admin_support(self):
        # Reject OTP/card secrets in complaint text
        bad = self.client.post("/api/complaints", json={
            "category": "payment_fraud",
            "suspect_identifier": "https://fake-bank.example",
            "description": "Caller tricked me and my OTP is 123456 for the transfer.",
            "consent": True,
        })
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.get_json()["error_code"], "COMPLAINT_SENSITIVE_DATA_BLOCKED")

        # Reject 3-digit CVV as well
        bad_cvv = self.client.post("/api/complaints", json={
            "category": "payment_fraud",
            "suspect_identifier": "upi-scam@bank",
            "description": "Caller tricked me and asked for card details with cvv 482 on screen.",
            "consent": True,
        })
        self.assertEqual(bad_cvv.status_code, 400)
        self.assertEqual(bad_cvv.get_json()["error_code"], "COMPLAINT_SENSITIVE_DATA_BLOCKED")

        # Valid complaint -> track -> delete -> verify gone
        created = self.client.post("/api/complaints", json={
            "category": "fake_website",
            "suspect_identifier": "https://phish-complaint.example",
            "description": "Received an SMS claiming KYC expired and asking to visit this fake domain.",
            "consent": True,
        })
        self.assertEqual(created.status_code, 201)
        payload = created.get_json()
        ref = payload["complaint"]["reference"]
        tok = payload["tracking_token"]

        deleted = self.client.delete("/api/complaints/status", json={"reference": ref, "tracking_token": tok})
        self.assertEqual(deleted.status_code, 200)
        after = self.client.post("/api/complaints/status", json={"reference": ref, "tracking_token": tok})
        self.assertEqual(after.status_code, 404)

        # Staff support endpoint + audit log
        self.client.post("/api/support", json={
            "name": "Alice", "email": "alice@example.com", "topic": "Other",
            "message": "Need help reviewing a suspicious file report.",
        })
        with patch.dict(os.environ, {"NEXGUARD_ADMIN_TOKEN": "test-staff-secret"}):
            unauth = self.client.get("/api/admin/support")
            self.assertEqual(unauth.status_code, 401)
            sup = self.client.get("/api/admin/support", headers={"X-Admin-Token": "test-staff-secret"})
            self.assertEqual(sup.status_code, 200)
            self.assertTrue(len(sup.get_json()["messages"]) >= 1)

    def test_complaint_impersonation_scan_facts_and_ownership(self):
        # Impersonation complaint without linked scan clearly labels claims vs unchecked status
        resp = self.client.post("/api/complaints", json={
            "category": "impersonation",
            "suspect_identifier": "@fake_bank_support_desk",
            "description": "Someone impersonating bank support requested a screen-share app via Telegram.",
            "evidence_notes": "Saved Telegram handle and chat screenshots locally.",
            "consent": True,
        })
        self.assertEqual(resp.status_code, 201)
        c1 = resp.get_json()["complaint"]
        self.assertIsNone(c1["scan_facts"])
        self.assertIn("SECTION 1: USER-PROVIDED CLAIMS", c1["draft"])
        self.assertIn("SECTION 2: TECHNICAL FACTS CHECKED BY NEXGUARD", c1["draft"])
        self.assertIn("No NexGuard scan record was linked", c1["draft"])
        self.assertIn("https://cybercrime.gov.in/", c1["draft"])
        self.assertTrue(len(c1["guidance"]["evidence_checklist"]) >= 3)

        # User A registers, logs in, scans a suspicious URL, and links that scan_id
        self.client.post("/api/register", json={"email": "compA@example.com", "password": "Password123!"})
        self.client.post("/api/login", json={"email": "compA@example.com", "password": "Password123!"})
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("https://other-entry.example\n")
        scan_a = self.client.post("/api/scan/url", json={"url": "https://paypa1-alert-support.xyz/verify"}).get_json()
        scan_id_a = scan_a["scan_id"]

        linked = self.client.post("/api/complaints", json={
            "category": "call_or_message",
            "suspect_identifier": "+919999900000 / https://paypa1-alert-support.xyz/verify",
            "description": "Received SMS with a link impersonating PayPal support asking for urgent verification.",
            "scan_id": scan_id_a,
            "consent": True,
        })
        self.assertEqual(linked.status_code, 201)
        c2 = linked.get_json()["complaint"]
        self.assertIsNotNone(c2["scan_facts"])
        self.assertEqual(c2["scan_facts"]["scan_id"], scan_id_a)
        self.assertIn(scan_id_a, c2["draft"])
        self.assertIn("May imitate Paypal", c2["draft"])
        self.assertIn("https://sancharsaathi.gov.in/", c2["draft"])
        if c2["scan_facts"].get("partial_result"):
            self.assertIn("Partial scan notice:", c2["draft"])

        # Edited draft is persisted when safe, and blocked if it contains secrets
        bad_edit = self.client.post("/api/complaints", json={
            "category": "payment_fraud",
            "suspect_identifier": "scam@upi",
            "description": "Paid a fake booking deposit after a fraudulent call.",
            "edited_draft": "SECTION 1: USER-PROVIDED CLAIMS\nMy UPI PIN is 4829",
            "consent": True,
        })
        self.assertEqual(bad_edit.status_code, 400)
        self.assertEqual(bad_edit.get_json()["error_code"], "COMPLAINT_SENSITIVE_DATA_BLOCKED")

        custom_draft = "SECTION 1: USER-PROVIDED CLAIMS\nCustom reviewed timeline.\nSECTION 2: TECHNICAL FACTS CHECKED BY NEXGUARD\nNo scan attached."
        edited_resp = self.client.post("/api/complaints", json={
            "category": "payment_fraud",
            "suspect_identifier": "scam@upi",
            "description": "Paid a fake booking deposit after a fraudulent call.",
            "edited_draft": custom_draft,
            "consent": True,
        })
        self.assertEqual(edited_resp.status_code, 201)
        ed_json = edited_resp.get_json()
        tracked = self.client.post("/api/complaints/status", json={
            "reference": ed_json["complaint"]["reference"],
            "tracking_token": ed_json["tracking_token"],
        })
        self.assertEqual(tracked.status_code, 200)
        self.assertEqual(tracked.get_json()["complaint"]["draft"], custom_draft)

        # User B must NOT be able to link User A's scan_id
        self.client.post("/api/logout")
        self.client.post("/api/register", json={"email": "compB@example.com", "password": "Password123!"})
        self.client.post("/api/login", json={"email": "compB@example.com", "password": "Password123!"})
        stolen = self.client.post("/api/complaints", json={
            "category": "fake_website",
            "suspect_identifier": "https://paypa1-alert-support.xyz/verify",
            "description": "Attempting to attach another user's scan ID to my complaint draft.",
            "scan_id": scan_id_a,
            "consent": True,
        })
        self.assertEqual(stolen.status_code, 404)
        self.assertEqual(stolen.get_json()["error_code"], "SCAN_NOT_FOUND")
        self.client.post("/api/logout")

    def test_complaint_security_hardening_limits_audit_and_retention(self):
        import sqlite3
        from contextlib import closing
        from datetime import datetime, timedelta, timezone

        # 1. Legitimate narrative mentioning OTP/password concepts + postal PIN must NOT be falsely rejected
        ok_resp = self.client.post("/api/complaints", json={
            "category": "call_or_message",
            "suspect_identifier": "+919811100000",
            "description": "Caller asked for OTP verification and claimed a password reset near branch PIN 560001.",
            "consent": True,
        })
        self.assertEqual(ok_resp.status_code, 201)
        self.assertEqual(ok_resp.headers.get("Cache-Control"), "no-store")
        ok_data = ok_resp.get_json()
        ref = ok_data["complaint"]["reference"]
        tok = ok_data["tracking_token"]

        # Verify tracking_token is NOT stored in plaintext in SQLite
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            row = conn.execute("SELECT tracking_token_hash, description FROM complaints WHERE complaint_ref = ?", (ref,)).fetchone()
            self.assertIsNotNone(row)
            self.assertNotEqual(row[0], tok)
            self.assertEqual(len(row[0]), 64)

        # 2. Malformed non-string fields, real credentials (PAN / password assignment / ATM PIN), and oversized payload (>32KB without Content-Length)
        bad_type = self.client.post("/api/complaints", json={
            "category": "other",
            "suspect_identifier": ["list-not-allowed"],
            "description": "Valid length complaint description text over twenty chars.",
            "consent": True,
        })
        self.assertEqual(bad_type.status_code, 400)
        self.assertEqual(bad_type.get_json()["error_code"], "INVALID_COMPLAINT")

        for secret_text in (
            "Scammer got my ATM PIN 4321 at the fake ATM helper page.",
            "My account password: Hunter2! was entered on the phishing link.",
            "Entered card 4532 0151 1283 0366 on the suspicious checkout page.",
        ):
            bad_sec = self.client.post("/api/complaints", json={
                "category": "payment_fraud",
                "suspect_identifier": "https://bad-pay.example",
                "description": secret_text,
                "consent": True,
            })
            self.assertEqual(bad_sec.status_code, 400)
            self.assertEqual(bad_sec.get_json()["error_code"], "COMPLAINT_SENSITIVE_DATA_BLOCKED")

        big_payload = json.dumps({
            "category": "other",
            "suspect_identifier": "https://big.example",
            "description": "x" * (33 * 1024),
            "consent": True,
        }).encode("utf-8")
        big_resp = self.client.post(
            "/api/complaints",
            data=big_payload,
            content_type="application/json",
            environ_base={"CONTENT_LENGTH": ""},  # omit Content-Length header to test raw byte cap
        )
        self.assertEqual(big_resp.status_code, 413)
        self.assertEqual(big_resp.get_json()["error_code"], "COMPLAINT_TOO_LARGE")

        # 3. Staff access: weak (<16 chars) or wrong token rejected (401) and audit-logged without leaking secret
        with patch.dict(os.environ, {"NEXGUARD_ADMIN_TOKEN": "too-short"}):
            weak_res = self.client.get("/api/admin/complaints", headers={"X-Admin-Token": "too-short"})
            self.assertEqual(weak_res.status_code, 401)
        staff_secret = "very-strong-staff-token-1234"
        with patch.dict(os.environ, {"NEXGUARD_ADMIN_TOKEN": staff_secret}):
            bad_tok = self.client.get("/api/admin/complaints", headers={"X-Admin-Token": "wrong-secret-token"})
            self.assertEqual(bad_tok.status_code, 401)
            bad_note = self.client.patch(
                f"/api/admin/complaints/{ref}",
                headers={"X-Admin-Token": staff_secret},
                json={"status": "under_review", "note": "Do not put OTP 998877 here"},
            )
            self.assertEqual(bad_note.status_code, 400)
            good_upd = self.client.patch(
                f"/api/admin/complaints/{ref}",
                headers={"X-Admin-Token": staff_secret},
                json={"status": "under_review", "note": "Reviewed case details."},
            )
            self.assertEqual(good_upd.status_code, 200)
            self.assertEqual(good_upd.headers.get("Cache-Control"), "no-store")

        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            logs = conn.execute("SELECT action, actor, detail FROM admin_audit_logs").fetchall()
            actions = [r[0] for r in logs]
            self.assertIn("admin_auth_denied", actions)
            self.assertIn("update_complaint", actions)
            all_log_text = " ".join(" ".join(str(x) for x in r) for r in logs)
            self.assertNotIn(staff_secret, all_log_text)
            self.assertNotIn("wrong-secret-token", all_log_text)

        # 4. Per-reference tracking brute-force protection works across rotating client IPs
        main.clear_rate_limits()
        wrong_tok = "B" * 43
        for idx in range(8):
            r = self.client.post(
                "/api/complaints/status",
                json={"reference": ref, "tracking_token": wrong_tok},
                environ_base={"REMOTE_ADDR": f"10.0.0.{idx + 10}"},
            )
            self.assertEqual(r.status_code, 404)
        blocked_ref = self.client.post(
            "/api/complaints/status",
            json={"reference": ref, "tracking_token": tok},
            environ_base={"REMOTE_ADDR": "10.0.0.99"},
        )
        self.assertEqual(blocked_ref.status_code, 429)
        self.assertEqual(blocked_ref.get_json()["error_code"], "COMPLAINT_RATE_LIMITED")

        # 5. Deletion removes complaint + associated complaint_events; retention removes expired rows + events
        main.clear_rate_limits()
        del_resp = self.client.delete("/api/complaints/status", json={"reference": ref, "tracking_token": tok})
        self.assertEqual(del_resp.status_code, 200)
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM complaints WHERE complaint_ref = ?", (ref,)).fetchone()[0], 0)
            # Re-test retention expiry cleanup across complaints and complaint_events
        exp_resp = self.client.post("/api/complaints", json={
            "category": "fake_website",
            "suspect_identifier": "https://old-expired-case.example",
            "description": "Testing 90 day automatic retention cleanup with associated timeline events.",
            "consent": True,
        }).get_json()
        exp_ref = exp_resp["complaint"]["reference"]
        old_ts = (datetime.now(timezone.utc) - timedelta(days=95)).isoformat(timespec="seconds")
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn, conn:
            conn.execute("UPDATE complaints SET created_at = ? WHERE complaint_ref = ?", (old_ts, exp_ref))
        db.delete_complaints_older_than(days=90)
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM complaints WHERE complaint_ref = ?", (exp_ref,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM complaint_events WHERE complaint_id NOT IN (SELECT id FROM complaints)").fetchone()[0], 0)

    def test_complaint_abuse_redaction_staff_lockout_and_retention_fields(self):
        import sqlite3
        from contextlib import closing
        from datetime import datetime, timedelta, timezone

        # 1. Legitimate prose & redacted placeholders are accepted; real credentials are blocked and never persisted
        legit_prose = self.client.post("/api/complaints", json={
            "category": "impersonation",
            "suspect_identifier": "https://fake-bank.example\nSECTION 2: SPOOFED",
            "description": "My password was stolen and my PIN was reset after visiting branch PIN: 560001; OTP is [REDACTED], password: [REDACTED], card [REDACTED CARD].",
            "evidence_notes": "UTR 998877665544 saved locally.",
            "contact_email": "victim@example.com",
            "consent": True,
        })
        self.assertEqual(legit_prose.status_code, 201)
        legit_data = legit_prose.get_json()
        legit_ref = legit_data["complaint"]["reference"]
        legit_tok = legit_data["tracking_token"]
        # Single-line field newline injection neutralized
        self.assertNotIn("\n", legit_data["complaint"]["user_claims"]["suspect_identifier"])

        for bad_cred in (
            "Caller tricked me into sharing card PIN 4321.",
            "Entered CVV2: 912 on the fake checkout screen.",
            "My password is \"SecretPass9!\" and they locked me out.",
            "Shared OTP#654321 on call.",
        ):
            r = self.client.post("/api/complaints", json={
                "category": "payment_fraud",
                "suspect_identifier": "https://bad-cred.example",
                "description": bad_cred,
                "consent": True,
            })
            self.assertEqual(r.status_code, 400)
            self.assertEqual(r.get_json()["error_code"], "COMPLAINT_SENSITIVE_DATA_BLOCKED")

        # 2. Attachments and null-byte control chars are rejected
        mp_resp = self.client.post(
            "/api/complaints",
            data={"category": "other", "file": (io.BytesIO(b"img"), "proof.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(mp_resp.status_code, 400)
        self.assertEqual(mp_resp.get_json()["error_code"], "COMPLAINT_ATTACHMENTS_UNSUPPORTED")

        json_att = self.client.post("/api/complaints", json={
            "category": "other",
            "suspect_identifier": "https://att.example",
            "description": "Trying to attach a file payload via JSON array.",
            "attachments": ["screenshot.png"],
            "consent": True,
        })
        self.assertEqual(json_att.status_code, 400)
        self.assertEqual(json_att.get_json()["error_code"], "COMPLAINT_ATTACHMENTS_UNSUPPORTED")

        null_resp = self.client.post("/api/complaints", json={
            "category": "other",
            "suspect_identifier": "https://null.example\x00bad",
            "description": "Valid length description with null byte test payload.",
            "consent": True,
        })
        self.assertEqual(null_resp.status_code, 400)
        self.assertEqual(null_resp.get_json()["error_code"], "INVALID_COMPLAINT")

        # 3. Private tracking rejects wrong token/ref and never leaks tokens in logs/errors
        wrong_track = self.client.post("/api/complaints/status", json={
            "reference": legit_ref,
            "tracking_token": "Z" * 43,
        })
        self.assertEqual(wrong_track.status_code, 404)
        self.assertNotIn(legit_tok, wrong_track.get_data(as_text=True))

        # 4. Per-IP complaint rate limit (10/min) and support rate limit (10/min) + bounded support size
        main.clear_rate_limits()
        ip_env = {"REMOTE_ADDR": "198.51.100.200"}
        for idx in range(10):
            res = self.client.post("/api/complaints/status", json={"reference": f"NGC-{idx:012X}", "tracking_token": "A" * 43}, environ_base=ip_env)
            self.assertEqual(res.status_code, 404)
        ip_blocked = self.client.post("/api/complaints/status", json={"reference": "NGC-000000000099", "tracking_token": "A" * 43}, environ_base=ip_env)
        self.assertEqual(ip_blocked.status_code, 429)
        self.assertEqual(ip_blocked.get_json()["error_code"], "COMPLAINT_RATE_LIMITED")

        big_sup = self.client.post("/api/support", json={"name": "A", "email": "a@example.com", "topic": "Other", "message": "x" * (17 * 1024)})
        self.assertEqual(big_sup.status_code, 413)
        self.assertEqual(big_sup.get_json()["error_code"], "SUPPORT_TOO_LARGE")
        bad_sup = self.client.post("/api/support", json={"name": ["bad"], "email": "a@example.com", "topic": "Other", "message": "Valid message text."})
        self.assertEqual(bad_sup.status_code, 400)
        self.assertEqual(bad_sup.get_json()["error_code"], "INVALID_SUPPORT")
        sup_ip = {"REMOTE_ADDR": "198.51.100.201"}
        for _ in range(10):
            s_res = self.client.post("/api/support", json={"name": "A", "email": "a@example.com", "topic": "Other", "message": "Valid support message."}, environ_base=sup_ip)
            self.assertEqual(s_res.status_code, 201)
        s_blocked = self.client.post("/api/support", json={"name": "A", "email": "a@example.com", "topic": "Other", "message": "Valid support message."}, environ_base=sup_ip)
        self.assertEqual(s_blocked.status_code, 429)
        self.assertEqual(s_blocked.get_json()["error_code"], "SUPPORT_RATE_LIMITED")

        # 5. Failed staff auth lockout after 10 wrong attempts while valid staff from another IP works
        main.clear_rate_limits()
        staff_secret = "staff-secret-token-987654"
        attacker_ip = {"REMOTE_ADDR": "198.51.100.210"}
        staff_ip = {"REMOTE_ADDR": "198.51.100.211"}
        with patch.dict(os.environ, {"NEXGUARD_ADMIN_TOKEN": staff_secret}):
            for _ in range(10):
                fail_auth = self.client.get("/api/admin/complaints", headers={"X-Admin-Token": "wrong-guess-token"}, environ_base=attacker_ip)
                self.assertEqual(fail_auth.status_code, 401)
            locked_auth = self.client.get("/api/admin/complaints", headers={"X-Admin-Token": staff_secret}, environ_base=attacker_ip)
            self.assertEqual(locked_auth.status_code, 429)
            self.assertEqual(locked_auth.get_json()["error_code"], "ADMIN_RATE_LIMITED")

            # Valid staff from clean IP succeeds and updates status + audit-logs missing ref cleanly
            q_resp = self.client.get("/api/admin/complaints", headers={"X-Admin-Token": staff_secret}, environ_base=staff_ip)
            self.assertEqual(q_resp.status_code, 200)
            upd = self.client.patch(
                f"/api/admin/complaints/{legit_ref}",
                headers={"X-Admin-Token": staff_secret},
                json={"status": "under_review", "note": "Staff note: verifying timeline."},
                environ_base=staff_ip,
            )
            self.assertEqual(upd.status_code, 200)
            miss_upd = self.client.patch(
                "/api/admin/complaints/NGC-FFFFFFFFFFFF",
                headers={"X-Admin-Token": staff_secret},
                json={"status": "closed", "note": "Not here"},
                environ_base=staff_ip,
            )
            self.assertEqual(miss_upd.status_code, 404)

        # 6. Verify retention removes complaint, sensitive fields, and associated events without leaving secrets in audit logs
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            cid = conn.execute("SELECT id FROM complaints WHERE complaint_ref = ?", (legit_ref,)).fetchone()[0]
            self.assertGreaterEqual(conn.execute("SELECT COUNT(*) FROM complaint_events WHERE complaint_id = ?", (cid,)).fetchone()[0], 2)
            old_ts = (datetime.now(timezone.utc) - timedelta(days=91)).isoformat(timespec="seconds")
            with conn:
                conn.execute("UPDATE complaints SET created_at = ? WHERE id = ?", (old_ts, cid))
        deleted_cnt = db.delete_complaints_older_than(days=90)
        self.assertGreaterEqual(deleted_cnt, 1)
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM complaints WHERE id = ?", (cid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM complaint_events WHERE complaint_id = ?", (cid,)).fetchone()[0], 0)
            audit_rows = conn.execute("SELECT action, target_ref, actor, detail FROM admin_audit_logs").fetchall()
            audit_blob = " ".join(" ".join(str(x) for x in r) for r in audit_rows)
            self.assertIn("admin_auth_locked", [r[0] for r in audit_rows])
            self.assertIn("update_complaint_not_found", [r[0] for r in audit_rows])
            self.assertNotIn(staff_secret, audit_blob)
            self.assertNotIn(legit_tok, audit_blob)
            self.assertNotIn("Staff note: verifying timeline.", audit_blob)
            self.assertNotIn("victim@example.com", audit_blob)

    def test_vercel_static_config_and_hosted_capability_guards(self):
        root_dir = os.path.dirname(main.WEB_DIR)
        vercel_json_path = os.path.join(root_dir, "vercel.json")
        vercel_ignore_path = os.path.join(root_dir, ".vercelignore")
        self.assertTrue(os.path.exists(vercel_json_path))
        self.assertTrue(os.path.exists(vercel_ignore_path))
        with open(vercel_json_path, encoding="utf-8") as f:
            vcfg = json.load(f)
        self.assertEqual(vcfg.get("outputDirectory"), "Frontend")
        self.assertIsNone(vcfg.get("framework"))
        with open(vercel_ignore_path, encoding="utf-8") as f:
            ignore_txt = f.read()
        self.assertIn("Backend/", ignore_txt)

        # /config.js and /api/health expose capability flags with no-store on /config.js
        cfg = self.client.get("/config.js")
        self.assertEqual(cfg.status_code, 200)
        self.assertEqual(cfg.headers.get("Cache-Control"), "no-store")
        self.assertIn("window.NEXGUARD_CAPABILITIES", cfg.get_data(as_text=True))

        health = self.client.get("/api/health").get_json()
        self.assertTrue(health["capabilities"]["fileScan"])
        self.assertTrue(health["capabilities"]["complaintsSubmit"])

        # Hosted upload-disabled mode blocks file/APK/QR-image binary uploads while keeping URL/camera QR
        with patch.object(main, "HOSTED_DISABLE_UPLOADS", True):
            h_off = self.client.get("/api/health").get_json()
            self.assertFalse(h_off["capabilities"]["fileScan"])
            self.assertFalse(h_off["capabilities"]["apkScan"])
            self.assertFalse(h_off["capabilities"]["qrImageUpload"])
            self.assertEqual(h_off["capabilities"]["maxUploadMb"], 0)
            for route, fname in (
                ("/api/scan/file", "sample.txt"),
                ("/api/scan/apk", "sample.apk"),
                ("/api/scan/qr", "sample.png"),
            ):
                blocked = self.client.post(
                    route,
                    data={"file": (io.BytesIO(b"hello"), fname)},
                    content_type="multipart/form-data",
                )
                self.assertEqual(blocked.status_code, 403)
                self.assertEqual(blocked.get_json()["error_code"], "BINARY_UPLOADS_DISABLED")
            # JSON camera-decoded QR and URL checks remain functional
            with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
                f.write("https://hosted-url-check.example/clean\n")
            url_ok = self.client.post("/api/scan/url", json={"url": "https://hosted-url-check.example/ok"})
            self.assertEqual(url_ok.status_code, 200)

        # Hosted persistence-disabled mode blocks complaint/account/support persistence cleanly
        with patch.object(main, "PERSISTENCE_MODE", "none"), \
             patch.object(main, "DISABLE_COMPLAINTS_STORAGE", True):
            h_nop = self.client.get("/api/health").get_json()
            self.assertFalse(h_nop["capabilities"]["complaintsSubmit"])
            self.assertFalse(h_nop["capabilities"]["accounts"])
            self.assertEqual(h_nop["capabilities"]["persistence"], "none")
            comp_off = self.client.post("/api/complaints", json={
                "category": "other",
                "suspect_identifier": "https://x.example",
                "description": "Valid length complaint description text over twenty chars.",
                "consent": True,
            })
            self.assertEqual(comp_off.status_code, 503)
            self.assertEqual(comp_off.get_json()["error_code"], "PERSISTENCE_UNAVAILABLE")
            sup_off = self.client.post("/api/support", json={
                "name": "Alice", "email": "alice@example.com", "topic": "Other",
                "message": "Need help with hosted deployment.",
            })
            self.assertEqual(sup_off.status_code, 503)

    def test_frontend_contains_new_routes_and_handlers(self):
        web_dir = main.WEB_DIR
        with open(os.path.join(web_dir, "index.html"), encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(web_dir, "app.js"), encoding="utf-8") as f:
            js = f.read()
        with open(os.path.join(web_dir, "config.js"), encoding="utf-8") as f:
            cfg = f.read()
        self.assertIn('data-page="qr"', html)
        self.assertIn('data-page="feedback"', html)
        self.assertIn('qrExternalLookupConsent', html)
        self.assertIn("/api/scan/qr", js)
        self.assertIn("/api/feedback/summary", js)
        self.assertIn("renderCoverageHTML", js)
        self.assertIn("renderPipelineStepsHTML", js)
        self.assertIn("renderWhyBreakdownHTML", js)
        self.assertIn("exported_total", js)
        self.assertIn("complaintReviewPanel", html)
        self.assertIn("complaintLinkedScan", html)
        self.assertNotIn("complaintEmail", html)
        self.assertIn("showComplaintReview", js)
        self.assertIn("updateComplaintCategoryPrompts", js)
        self.assertIn("prepareComplaintFromScan", js)
        self.assertIn("data-prepare-report", js)
        self.assertIn("edited_draft", js)
        self.assertIn("downloadTextFile", js)
        self.assertIn("data-download-preview", js)
        self.assertIn("data-download-draft", js)
        self.assertIn("redactSensitiveText", js)
        self.assertIn("isSafeSecretMatch", js)
        self.assertIn("luhnValid", js)
        self.assertNotIn("one-minute", html.lower())
        self.assertIn("openSavedScan", js)
        self.assertIn("engineScopeLabel", js)
        self.assertIn("coverage-note", js)
        self.assertIn("http://127.0.0.1:8000", cfg)
        self.assertIn("backendDownError", js)
        self.assertNotIn("if (API_BASE) return serverCheck(o);", js)
        self.assertNotIn("addDemoProgress", js)


if __name__ == "__main__":
    unittest.main(verbosity=2)
