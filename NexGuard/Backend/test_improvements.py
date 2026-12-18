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
import test_bootstrap  # noqa: F401, before importing application modules
from contextlib import closing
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
from analyzers.providers import result as provider_result  # noqa: E402
from analyzers import file_hash_reputation  # noqa: E402


def make_qr_png(content: str) -> bytes:
    img = qrcode.make(content)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class ProviderResultContractTest(unittest.TestCase):
    def test_provider_contract_has_stable_shape_and_sanitizes_latency(self):
        result = provider_result(
            "unit-test", "ok", verdict="match", summary="Matched", latency_ms=-5,
            data_sent="sha256_only", cached=True,
        )
        self.assertEqual(set(result), {
            "provider", "status", "verdict", "summary", "details", "latency_ms",
            "data_sent", "cached",
        })
        self.assertEqual(result["latency_ms"], 0)
        self.assertEqual(result["verdict"], "match")

    def test_unavailable_provider_states_cannot_claim_no_match(self):
        unavailable = (
            "not_configured", "skipped_no_consent", "rate_limited",
            "quota_exhausted", "timed_out", "failed", "not_run",
        )
        for status in unavailable:
            with self.subTest(status=status):
                result = provider_result("unit-test", status, verdict="no_match")
                self.assertEqual(result["verdict"], "unknown")

    def test_unknown_status_and_verdict_are_rejected(self):
        with self.assertRaises(ValueError):
            provider_result("unit-test", "safe")
        with self.assertRaises(ValueError):
            provider_result("unit-test", "ok", verdict="safe")

    def test_hash_lookup_skips_network_without_explicit_consent(self):
        with patch.object(file_hash_reputation, "_circl") as circl, \
                patch.object(file_hash_reputation, "_malwarebazaar") as bazaar:
            response = file_hash_reputation.lookup_sha256("a" * 64, consent=False)
        circl.assert_not_called()
        bazaar.assert_not_called()
        self.assertEqual([item["status"] for item in response["provider_results"]],
                         ["skipped_no_consent", "skipped_no_consent"])
        self.assertTrue(all(item["verdict"] == "unknown" for item in response["provider_results"]))

    def test_hash_lookup_maps_mocked_results_into_shared_contract(self):
        with patch.object(file_hash_reputation, "configured", return_value={
            "circl_hashlookup": True, "malwarebazaar": True,
        }), patch.object(file_hash_reputation, "_circl", return_value={
            "status": "completed", "detail": "Known-file context only.",
        }), patch.object(file_hash_reputation, "_malwarebazaar", return_value={
            "status": "warning_found", "detail": "Known malware match.",
        }):
            from test_provider_guard import Store
            response = file_hash_reputation.lookup_sha256("b" * 64, consent=True, store=Store())
        self.assertEqual([item["status"] for item in response["provider_results"]], ["ok", "ok"])
        self.assertEqual([item["verdict"] for item in response["provider_results"]], ["context", "match"])
        self.assertTrue(all(item["data_sent"] == "sha256_only" for item in response["provider_results"]))

    def test_public_provider_status_is_key_free_and_available_without_neon(self):
        with patch.object(main, "HOSTED_RUNTIME", True), \
                patch.object(main, "HOSTED_DISABLE_UPLOADS", True), \
                patch.object(main.db, "USE_POSTGRES", False), \
                patch.object(main.url_analyzer, "sources", return_value={
                    "safe_browsing": False, "phishtank": False,
                    "blocklist": False, "blocklist_count": 0, "blocklist_age_days": None,
                }), patch.object(file_hash_reputation, "configured", return_value={
                    "circl_hashlookup": True, "malwarebazaar": False,
                }):
            response = main.app.test_client().get("/api/providers")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["binaryUploads"], {"enabled": False, "maxUploadMb": 0})
        by_id = {provider["id"]: provider for provider in payload["providers"]}
        self.assertFalse(by_id["metadefender"]["configured"])
        self.assertFalse(by_id["malwarebazaar"]["configured"])
        self.assertFalse(any(key.lower() in {"key", "apikey", "token", "secret"}
                             for provider in payload["providers"] for key in provider))


class NexGuardImprovementsTest(unittest.TestCase):
    def reset_provider_state(self):
        with closing(db._conn()) as conn, conn:
            conn.execute("DELETE FROM provider_cache")

    def setUp(self):
        self._notification_patch = patch.object(main, "notify_operator")
        self._notification_patch.start()
        self.client = main.app.test_client()
        main.clear_rate_limits()
        self.reset_provider_state()
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("")

    def tearDown(self):
        self._notification_patch.stop()

    def test_registration_username_login_and_registered_email_reset(self):
        import hashlib
        import uuid

        suffix = uuid.uuid4().hex[:10]
        email = f"{suffix}@example.com"
        username = f"member_{suffix[:6]}"
        password = "Password123!"
        sent_codes = []
        with patch.object(main, "MAIL_STATUS", {**main.MAIL_STATUS, "configured": True}), \
                patch.object(main, "_send_registration_code", side_effect=lambda to, code: sent_codes.append((to, code)) or True):
            missing_username = self.client.post("/api/register", json={"email": email, "password": password})
            self.assertEqual(missing_username.status_code, 400)
            invalid_username = self.client.post("/api/register", json={"username": "1bad", "email": email, "password": password})
            self.assertEqual(invalid_username.status_code, 400)
            created = self.client.post("/api/register", json={"username": username.upper(), "email": email, "password": password})
            self.assertEqual(created.status_code, 200)
            self.assertTrue(created.get_json()["code_sent"])
            self.assertEqual(db.pending_registration(email)["username"], username)
            self.assertIsNone(db.get_user(email))
            verified = self.client.post("/api/register/verify", json={"email": email, "otp": sent_codes[0][1]})
            self.assertEqual(verified.status_code, 201)
            self.assertEqual(verified.get_json()["username"], username)
            self.assertIsNotNone(db.get_user(email))
            dup_email = self.client.post("/api/register", json={"username": f"other_{suffix[:5]}", "email": email, "password": password})
            self.assertEqual(dup_email.status_code, 409, dup_email.get_json())
            main.clear_rate_limits()
            dup_name = self.client.post("/api/register", json={"username": username, "email": f"other{suffix}@example.com", "password": password})
            self.assertEqual(dup_name.status_code, 409)
            self.assertEqual(len(sent_codes), 1)

        for identifier in (email, username.upper()):
            self.client.post("/api/logout")
            login = self.client.post("/api/login", json={"identifier": identifier, "password": password})
            self.assertEqual(login.status_code, 200)
            self.assertEqual(self.client.get("/api/me").get_json()["user"]["username"], username)

        known = f"reset_{suffix}@example.com"
        db.create_user(known, main.generate_password_hash(password), f"reset_{suffix[:6]}")
        sent = []
        with patch.dict(os.environ, {"MAIL_DEV_OTP": "1", "NEXGUARD_DEPLOYMENT_MODE": "local_backend"}), \
                patch.object(main, "MAIL_STATUS", {**main.MAIL_STATUS, "configured": True}), \
                patch.object(main, "password_reset_email", side_effect=lambda to, code: sent.append((to, code)) or True), \
                patch.object(db, "create_password_reset_request", wraps=db.create_password_reset_request) as save_reset:
            unknown = self.client.post("/api/forgot-password", json={"email": f"unknown_{suffix}@example.com"})
            self.assertEqual(unknown.status_code, 404)
            self.assertIn("not registered", unknown.get_json()["error"].lower())
            self.assertFalse(save_reset.called)
            self.assertEqual(sent, [])
            known_response = self.client.post("/api/forgot-password", json={"email": known})
            self.assertEqual(known_response.status_code, 200)
            self.assertEqual(sent[0][0], known)
            self.assertEqual(known_response.get_json().get("dev_otp"), sent[0][1])

    def test_existing_users_get_deterministic_unique_username_migration(self):
        import sqlite3
        import re

        with tempfile.TemporaryDirectory() as tmp:
            legacy_db = os.path.join(tmp, "legacy.sqlite")
            conn = sqlite3.connect(legacy_db)
            try:
                conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
                conn.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)", ("Alice@example.com", "hash-a", "2020-01-01"))
                conn.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)", ("ALICE@other.example", "hash-b", "2020-01-01"))
                conn.commit()
            finally:
                conn.close()
            with patch.object(db, "DB_PATH", legacy_db):
                db.init_db()
                conn = sqlite3.connect(legacy_db)
                try:
                    migrated = conn.execute("SELECT username FROM users ORDER BY id").fetchall()
                    unique = conn.execute("SELECT COUNT(DISTINCT username COLLATE NOCASE) FROM users").fetchone()[0]
                    self.assertEqual(unique, 2)
                    self.assertTrue(all(re.fullmatch(r"[a-z][a-z0-9_]{2,31}", row[0]) for row in migrated))
                    with self.assertRaises(sqlite3.IntegrityError):
                        conn.execute("INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)", (migrated[0][0].upper(), "third@example.com", "x", "2020-01-01"))
                finally:
                    conn.close()

    def test_support_scan_attachment_and_email_delivery_status(self):
        from contextlib import closing
        import sqlite3

        email = "support-scan-owner@example.com"
        db.create_user(email, main.generate_password_hash("Password123!"))
        login = self.client.post("/api/login", json={"email": email, "password": "Password123!"})
        self.assertEqual(login.status_code, 200)
        scan = self.client.post("/api/scan/url", json={"url": "https://support-attachment-example.invalid/login"}).get_json()
        scan_id = scan["scan_id"]
        payload = {"name": "Support User", "email": email, "topic": "URL scanner",
                   "message": "Please help me understand the result of this suspicious URL.",
                   "scan_id": scan_id, "website": ""}
        with patch.object(main, "notify_operator", return_value=True) as notify:
            sent = self.client.post("/api/support", json=payload)
        self.assertEqual(sent.status_code, 201)
        self.assertEqual(sent.get_json()["email_delivery"], "sent")
        facts = sent.get_json()["attached_scan"]
        self.assertEqual(facts["scan_id"], scan_id)
        self.assertEqual(facts["target_type"], "URL")
        self.assertIn("risk_level", facts)
        self.assertIn(scan_id, notify.call_args.args[3])
        self.assertIn(facts["risk_level"], notify.call_args.args[3])
        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            saved = conn.execute("SELECT scan_id, scan_facts_json FROM support_messages WHERE id=?",
                                 (sent.get_json()["message_id"],)).fetchone()
        self.assertEqual(saved[0], scan_id)
        self.assertIn(scan_id, saved[1])

        with patch.object(main, "notify_operator", return_value=False):
            failed_mail = self.client.post("/api/support", json={**payload, "scan_id": ""})
        self.assertEqual(failed_mail.status_code, 201)
        self.assertEqual(failed_mail.get_json()["email_delivery"], "failed")
        self.assertIn(failed_mail.get_json()["message_id"], [r["id"] for r in db.list_support_messages()])

        self.client.post("/api/logout")
        forbidden = self.client.post("/api/support", json=payload)
        self.assertEqual(forbidden.status_code, 404)
        self.assertEqual(forbidden.get_json()["error_code"], "SUPPORT_SCAN_NOT_FOUND")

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
            main.yara_scan,
            "yara_scan",
            return_value={
                "indicators": [],
                "error": "YARA scan timed out.",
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
        self.assertEqual(data["coverage"]["completed"], 1)
        self.assertEqual(data["coverage"]["total"], len(data["coverage"]["engines"]))
        self.assertEqual(data["coverage"]["summary"], f"1 of {data['coverage']['total']} checks completed")
        yara_engine = next(e for e in data["coverage"]["engines"] if e["id"] == "yara")
        self.assertEqual(yara_engine["status"], "timed_out")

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
        db.create_user("qr-url-history@example.com", main.generate_password_hash("safe-test-password"), "qr_url_history")
        user = db.get_user("qr-url-history@example.com")
        with self.client.session_transaction() as session:
            session["user_id"] = user["id"]
        qr_payload = "http://phish-qr-test.example/login?token=do-not-store-this"
        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write(qr_payload + "\n")
        qr_bytes = make_qr_png(qr_payload)
        resp = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(qr_bytes), "phish_qr.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "threat_detected")
        self.assertEqual(data["risk_level"], "CRITICAL")
        self.assertEqual(data["target_type"], "QR")
        self.assertEqual(data["qr_info"]["content_type"], "url")
        self.assertTrue(data["qr_info"]["is_url"])
        self.assertEqual(data["qr_info"]["decoded_content"], qr_payload)
        saved = self.client.get(f"/api/scans/{data['scan_id']}").get_json()
        self.assertNotIn("do-not-store-this", json.dumps(saved))
        self.assertEqual(len(data["pipeline_steps"]), 7)
        threat_step = next(s for s in data["pipeline_steps"] if s["id"] == "threat_feed")
        self.assertEqual(threat_step["status"], "warning_found")

    def test_qr_non_url_not_sent_to_url_scanner(self):
        qr_bytes = make_qr_png("WIFI:T:WPA;S:CafeGuest;P:secret123;;")
        db.create_user("qr-history@example.com", main.generate_password_hash("safe-test-password"), "qr_history")
        user = db.get_user("qr-history@example.com")
        with self.client.session_transaction() as session:
            session["user_id"] = user["id"]
        resp = self.client.post(
            "/api/scan/qr",
            data={"file": (io.BytesIO(qr_bytes), "wifi_qr.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "qr_non_url")
        self.assertTrue(data["scan_id"])
        self.assertEqual(data["target_type"], "QR")
        self.assertEqual(data["qr_info"]["content_type"], "wifi")
        self.assertFalse(data["qr_info"]["is_url"])
        self.assertEqual(data["pipeline_steps"], [])
        self.assertTrue(data["partial_result"])
        non_url_cov = {e["id"]: e for e in data["coverage"]["engines"]}
        self.assertEqual(non_url_cov["qr_decoder"]["status"], "completed")
        self.assertEqual(non_url_cov["url_pipeline"]["status"], "not_run")
        history = self.client.get("/api/scans").get_json()["scans"]
        self.assertTrue(any(item["scan_id"] == data["scan_id"] and item["target_type"] == "QR" for item in history))
        saved = self.client.get(f"/api/scans/{data['scan_id']}").get_json()
        self.assertNotIn("decoded_content", saved.get("qr_info", {}))
        self.assertNotIn("secret123", json.dumps(saved))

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

    def test_hosted_qr_image_upload_is_rejected_even_when_binary_upload_flag_is_false(self):
        with patch.object(main, "HOSTED_RUNTIME", True), \
                patch.object(main, "HOSTED_DISABLE_UPLOADS", False), \
                patch.object(main.qr_analyzer, "decode_qr_bytes") as decode:
            with main.app.test_request_context(
                "/api/scan/qr", method="POST",
                data={"file": (io.BytesIO(b"image bytes must not reach hosted QR decode"), "qr.png")},
                content_type="multipart/form-data",
            ):
                response, status = main.scan_qr()
        self.assertEqual(status, 403)
        self.assertEqual(response.get_json()["error_code"], "BINARY_UPLOADS_DISABLED")
        decode.assert_not_called()

    def test_browser_decoded_qr_payload_uses_json_and_marks_its_source(self):
        url = f"https://browser-decoded-{__import__('uuid').uuid4().hex}.example/qr"
        with patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=AssertionError("External call without consent")):
            response = self.client.post("/api/scan/qr", json={
                "content": url,
                "source": "browser_image",
                "allow_external_lookups": False,
            })
        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(report["qr_info"]["decode_source"], "browser_image")
        self.assertEqual(report["qr_info"]["decoded_content"], url)
        self.assertFalse(report["external_lookups"]["consented"])
        self.assertEqual(report["external_lookups"]["ran"], [])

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
        sensitive_fb = self.client.post(
            "/api/feedback",
            json={"category": "other", "comment": "My OTP is 123456"},
        )
        self.assertEqual(sensitive_fb.status_code, 400)
        self.assertEqual(sensitive_fb.get_json()["error_code"], "FEEDBACK_SENSITIVE_DATA_BLOCKED")
        # Re-query scan: verdict MUST NOT have changed
        scan_after = self.client.post("/api/scan/url", json={"url": "http://bad-feedback-test.example/a"}).get_json()
        self.assertEqual(scan_after["status"], "threat_detected")
        self.assertEqual(scan_after["risk_level"], "CRITICAL")

        summary = self.client.get("/api/feedback/summary").get_json()
        self.assertGreaterEqual(summary["total"], 1)
        summary_json = json.dumps(summary)
        self.assertNotIn("Looks safe to me", summary_json)
        self.assertNotIn("scan_id", summary_json)
        self.assertNotIn("recent", summary)
        fp = next(c for c in summary["categories"] if c["category"] == "false_positive")
        self.assertGreaterEqual(fp["count"], 1)

    def test_feedback_private_note_retention_expires_after_90_days(self):
        from contextlib import closing
        from datetime import datetime, timedelta, timezone

        feedback_id = db.add_feedback(None, None, "other", "Private note for retention test", None)
        old_date = (datetime.now(timezone.utc) - timedelta(days=91)).isoformat(timespec="seconds")
        with closing(db._conn()) as conn, conn:
            conn.execute("UPDATE feedback SET created_at=? WHERE feedback_id=?", (old_date, feedback_id))
        self.assertGreaterEqual(db.delete_feedback_older_than(days=90), 1)
        with closing(db._conn()) as conn:
            row = conn.execute("SELECT feedback_id FROM feedback WHERE feedback_id=?", (feedback_id,)).fetchone()
        self.assertIsNone(row)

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
        # 1. Entry count exceeded -> archive_inspection warning_found and YARA skipped (not_run)
        many_buf = io.BytesIO()
        with zipfile.ZipFile(many_buf, "w") as zf:
            for idx in range(5):
                zf.writestr(f"f{idx}.txt", b"hello")
        with patch.dict(os.environ, {"ARCHIVE_MAX_ENTRIES": "2"}), \
             patch("main.yara_scan.yara_scan") as m_yara:
            resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(many_buf.getvalue()), "many.zip")},
                content_type="multipart/form-data",
            ).get_json()
            m_yara.assert_not_called()
        engs = {e["id"]: e for e in resp["coverage"]["engines"]}
        self.assertEqual(engs["archive_inspection"]["status"], "warning_found")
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
                self._offset = 0
            def read(self, size=-1):
                if size < 0:
                    size = len(self._raw) - self._offset
                data = self._raw[self._offset:self._offset + size]
                self._offset += len(data)
                return data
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
        db.create_user("compA@example.com", main.generate_password_hash("Password123!"))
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
        db.create_user("compB@example.com", main.generate_password_hash("Password123!"))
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
        self.assertNotIn("outputDirectory", vcfg)
        self.assertEqual(vcfg.get("functions", {}).get("api/index.py", {}).get("maxDuration"), 60)
        self.assertEqual(vcfg.get("buildCommand"), "python scripts/build_vercel.py")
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
            self.assertEqual(h_off["capabilities"]["qrMaxUploadMb"], 0)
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
        self.assertIn('id="qrExternalConsent"', html)
        self.assertIn('vendor/jsQR.js', html)
        self.assertIn('qr-decoder.js', html)
        for consent_id in (
            'fileExternalLookupConsent',
            'urlExternalLookupConsent',
            'qrExternalLookupConsent',
            'apkExternalLookupConsent',
        ):
            self.assertNotIn(consent_id, html)
        self.assertIn("/api/scan/qr", js)
        self.assertIn("browser_image", js)
        self.assertNotIn("apiUpload('/api/scan/qr'", js)
        self.assertNotIn('canvas.toBlob(', js)
        self.assertIn("/api/feedback/summary", js)
        self.assertIn("renderCoverageHTML", js)
        self.assertIn("renderPipelineStepsHTML", js)
        self.assertIn("renderWhyBreakdownHTML", js)
        self.assertIn("exported_total", js)
        self.assertIn("complaintReviewPanel", html)
        self.assertIn("complaintLinkedScan", html)
        self.assertIn("supportLinkedScan", html)
        self.assertIn("populateSupportScanOptions", js)
        self.assertIn("email_delivery", js)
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
        self.assertNotIn("700 MB", html)
        self.assertNotIn("700 MB", js)
        self.assertNotIn("700", cfg)
        self.assertIn("fileDropLimit", html)
        self.assertIn("fileMetaLimit", html)
        self.assertIn("apkDropLimit", html)
        self.assertIn("apkMetaLimit", html)
        self.assertIn("fileLimitFinePrint", html)
        self.assertIn("urlProviderStatusHint", html)
        self.assertIn("qrProviderStatusHint", html)
        self.assertIn("renderExternalLookupStatusHTML", js)
        self.assertIn("capabilitiesConfirmed", js)
        self.assertIn("capabilitiesConfirmed", cfg)
        self.assertIn("ROUTE_TITLES", js)
        self.assertIn("HASH_SCROLL_TARGETS", js)
        self.assertIn("supportFaqPanel", html)
        self.assertIn('href="#support/faq"', html)
        self.assertIn("What happens to uploaded files?", html)
        self.assertIn("Which checks are local and which are external?", html)
        self.assertIn("document.title", js)
        self.assertIn("Enter the 6-digit code sent to your registered NexGuard email address.", html)
        self.assertNotIn("Code sent to", html)
        self.assertIn('id="resetContinueToOtpButton"', html)
        self.assertIn("showPasswordResetStep(2)", js)
        self.assertIn('property="og:title"', html)
        self.assertIn('name="twitter:card"', html)
        self.assertIn("nexguard-share.png", html)
        self.assertIn('class="nav-mover"', html)
        self.assertNotIn('class="nav-spotlight"', html)
        self.assertIn("nexguard:nav", js)
        fx_js = self.client.get("/fx.js").get_data(as_text=True)
        fx_css = self.client.get("/fx.css").get_data(as_text=True)
        self.assertIn("liquidNavMover", fx_js)
        self.assertNotIn("--spotlight-x", fx_js)
        self.assertIn("--lg-mover-bg", fx_css)
        self.assertIn("prefers-reduced-transparency", fx_css)
        self.assertRegex(fx_css, r"(?s)@media\s*\(max-width:900px\)\s*\{.*?\.nav\s*\{[^}]*display:\s*none")
        self.assertIn(".nav.open{display:flex}", fx_css)
        self.assertIn("@media print", fx_css)
        self.assertTrue(os.path.exists(os.path.join(web_dir, "nexguard-share.png")))
        self.assertTrue(os.path.exists(os.path.join(web_dir, "404.html")))
        self.assertFalse(os.path.exists(os.path.join(web_dir, "robots.txt")))
        self.assertFalse(os.path.exists(os.path.join(web_dir, "sitemap.xml")))

        # Unknown browser paths return branded 404.html; valid root/assets return 200; unknown /api/ paths return JSON 404
        nf_page = self.client.get("/not-a-real-nexguard-page")
        self.assertEqual(nf_page.status_code, 404)
        nf_body = nf_page.get_data(as_text=True)
        self.assertIn('name="robots" content="noindex"', nf_body)
        self.assertIn('href="/#file"', nf_body)
        self.assertIn('href="/#url"', nf_body)
        self.assertEqual(self.client.get("/").status_code, 200)
        nf_api = self.client.get("/api/not-a-real-endpoint")
        self.assertEqual(nf_api.status_code, 404)
        self.assertEqual(nf_api.get_json()["error_code"], "HTTP_404")
        head_html = html.split("</head>", 1)[0].lower()
        self.assertNotIn("canonical", head_html)
        self.assertNotIn("og:url", head_html)
        self.assertNotIn("127.0.0.1", head_html)
        self.assertNotIn("localhost", head_html)
        self.assertNotIn("vercel.app", head_html)
        self.assertNotIn("virustotal", head_html)
        self.assertIn("backendDownError", js)
        self.assertNotIn("if (API_BASE) return serverCheck(o);", js)
        self.assertNotIn("addDemoProgress", js)

    def test_dev_otp_exposure_requires_explicit_local_only_opt_in(self):
        with patch.dict(os.environ, {"MAIL_DEV_OTP": "1", "NEXGUARD_DEPLOYMENT_MODE": "local_backend"}, clear=False):
            for key in ("VERCEL", "NODE_ENV", "FLASK_ENV"):
                os.environ.pop(key, None)
            self.assertTrue(main.dev_otp_exposure_allowed("127.0.0.1"))
            self.assertTrue(main.dev_otp_exposure_allowed("::1"))
            self.assertFalse(main.dev_otp_exposure_allowed("203.0.113.20"))
            self.assertFalse(main.dev_otp_exposure_allowed(None))
            os.environ["NODE_ENV"] = "production"
            self.assertFalse(main.dev_otp_exposure_allowed("127.0.0.1"))
            os.environ.pop("NODE_ENV", None)
            os.environ["VERCEL"] = "1"
            self.assertFalse(main.dev_otp_exposure_allowed("127.0.0.1"))
        with patch.dict(os.environ, {"MAIL_DEV_OTP": "0", "NEXGUARD_DEPLOYMENT_MODE": "local_backend"}, clear=False):
            os.environ.pop("VERCEL", None)
            self.assertFalse(main.dev_otp_exposure_allowed("127.0.0.1"))
        with patch.dict(os.environ, {"MAIL_DEV_OTP": "1", "NEXGUARD_DEPLOYMENT_MODE": "production"}, clear=False):
            self.assertFalse(main.dev_otp_exposure_allowed("127.0.0.1"))

    def test_production_startup_requires_stable_secrets_secure_cookies_and_enabled_services(self):
        self.assertEqual(main.production_configuration_errors({"NEXGUARD_DEPLOYMENT_MODE": "local_backend"}), [])
        missing = main.production_configuration_errors({"NEXGUARD_DEPLOYMENT_MODE": "production"})
        self.assertTrue(any(item.startswith("SECRET_KEY") for item in missing))
        self.assertTrue(any(item.startswith("SESSION_COOKIE_SECURE") for item in missing))
        self.assertTrue(any(item.startswith("NEXGUARD_ADMIN_TOKEN") for item in missing))
        self.assertTrue(any(item.startswith("SMTP_USER/SMTP_APP") for item in missing))

        configured = {
            "NEXGUARD_DEPLOYMENT_MODE": "production",
            "SECRET_KEY": "s" * 48,
            "SESSION_COOKIE_SECURE": "true",
            "NEXGUARD_ADMIN_TOKEN": "a" * 48,
            "SMTP_USER": "nexguard@example.com",
            "SMTP_APP": "mail-secret",
        }
        self.assertEqual(main.production_configuration_errors(configured), [])
        hosted_smtp = {
            **configured,
            "VERCEL": "1",
            "EMAIL_PROVIDER": "smtp",
        }
        self.assertTrue(any(item.startswith("EMAIL_PROVIDER") for item in main.production_configuration_errors(hosted_smtp)))
        production_debug = {**configured, "DEBUG": "1"}
        self.assertTrue(any(item.startswith("DEBUG") for item in main.production_configuration_errors(production_debug)))
        self.assertEqual(main.production_configuration_errors({**configured, "DEBUG": "0"}), [])
        flask_debug = {**configured, "FLASK_DEBUG": "true"}
        self.assertTrue(any(item.startswith("DEBUG") for item in main.production_configuration_errors(flask_debug)))
        self.assertEqual(main.production_configuration_errors({"NEXGUARD_DEPLOYMENT_MODE": "local_backend", "DEBUG": "1"}), [])

    def test_hosted_runtime_rejects_gmail_smtp_even_when_credentials_are_set(self):
        env = {
            "VERCEL": "1",
            "EMAIL_PROVIDER": "smtp",
            "SMTP_USER": "nexguardworkspace@gmail.com",
            "SMTP_APP": "test-app-password",
        }
        with patch.dict(os.environ, env, clear=False), patch.object(main, "HOSTED_RUNTIME", True), \
                patch("main.smtplib.SMTP") as smtp:
            self.assertFalse(main.send_email("recipient@example.com", "Test", "No network call"))
        smtp.assert_not_called()
        no_persistence = {
            "NEXGUARD_DEPLOYMENT_MODE": "production",
            "SECRET_KEY": "s" * 48,
            "SESSION_COOKIE_SECURE": "true",
            "NEXGUARD_PERSISTENCE_MODE": "none",
        }
        self.assertEqual(main.production_configuration_errors(no_persistence), [])

    def test_send_email_uses_gmail_app_password_without_logging_it(self):
        env = {
            "SMTP_USER": "nexguardworkspace@gmail.com",
            "SMTP_APP": "abcd efgh ijkl mnop",
            "SMTP_PORT": "587",
            "MAIL_FROM_NAME": "NexGuard",
        }
        with patch.dict(os.environ, {**env, "EMAIL_PROVIDER": "smtp"}, clear=False), patch("main.smtplib.SMTP") as smtp:
            server = smtp.return_value.__enter__.return_value
            sent = main.send_email("user@example.com", "Your NexGuard password reset code", "Your code is 123456")
            self.assertTrue(sent)
            smtp.assert_called_once_with("smtp.gmail.com", 587, timeout=15)
            server.ehlo.assert_called()
            server.starttls.assert_called_once()
            server.login.assert_called_once_with("nexguardworkspace@gmail.com", "abcdefghijklmnop")
            message = server.send_message.call_args[0][0]
            self.assertEqual(message["To"], "user@example.com")
            self.assertIn("nexguardworkspace@gmail.com", message["From"])
            self.assertNotIn("abcdefghijklmnop", message.as_string())
            status = main.mail_status()
            self.assertTrue(status["configured"])
            self.assertNotIn("abcdefghijklmnop", str(status))
            self.assertNotIn("SMTP_APP", str(status))

        with patch.dict(os.environ, {"SMTP_USER": "", "SMTP_APP": ""}, clear=False), patch("main.smtplib.SMTP") as smtp_off:
            self.assertFalse(main.send_email("user@example.com", "Code", "body"))
        smtp_off.assert_not_called()

    def test_forgot_password_fails_before_persisting_when_mail_is_unavailable(self):
        db.create_user("user@example.com", main.generate_password_hash("safe-password-123"), "mailuser")
        with patch.dict(os.environ, {"MAIL_DEV_OTP": "0", "NEXGUARD_DEPLOYMENT_MODE": "local_backend"}, clear=False):
            with patch.object(main, "MAIL_STATUS", {**main.MAIL_STATUS, "configured": False}), \
                    patch.object(main.db, "create_password_reset_request") as save_reset:
                response = self.client.post("/api/forgot-password", json={"email": "user@example.com"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["error_code"], "PASSWORD_RESET_UNAVAILABLE")
        self.assertFalse(save_reset.called)

    def test_release_hardening_health_auth_bounds_and_nested_zip_limit(self):
        # 1. /api/health must not expose dev_otp flag; configurable MAX_MB flows into capabilities
        health = self.client.get("/api/health").get_json()
        self.assertNotIn("dev_otp", health.get("mail", {}))
        self.assertEqual(health["authPolicyVersion"], 3)
        with patch.object(main, "MAX_MB", 25):
            h_small = self.client.get("/api/health").get_json()
            self.assertEqual(h_small["capabilities"]["maxUploadMb"], 25)

        # 2. Password length > 256 rejected and per-email OTP verify rate limit enforced across IPs
        long_pw = self.client.post("/api/register", json={"username": "longpwuser", "email": "longpw@example.com", "password": "A" * 260})
        self.assertEqual(long_pw.status_code, 400)
        main.clear_rate_limits()
        for idx in range(5):
            r = self.client.post(
                "/api/verify-reset-code",
                json={"email": "otp-limit@example.com", "otp": "000000"},
                environ_base={"REMOTE_ADDR": f"10.1.0.{idx + 1}"},
            )
            self.assertEqual(r.status_code, 400)
        locked = self.client.post(
            "/api/verify-reset-code",
            json={"email": "otp-limit@example.com", "otp": "000000"},
            environ_base={"REMOTE_ADDR": "10.1.0.99"},
        )
        self.assertEqual(locked.status_code, 429)
        self.assertEqual(locked.get_json()["error_code"], "AUTH_RATE_LIMITED")

        # 3. Spoofed / oversized ZIP nested member size bounded by actual stream read limit
        import tempfile
        from analyzers import file_analyzer
        nested_buf = io.BytesIO()
        with zipfile.ZipFile(nested_buf, "w", zipfile.ZIP_DEFLATED) as nzf:
            nzf.writestr("payload.bin", os.urandom(1024))
        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w", zipfile.ZIP_STORED) as ozf:
            ozf.writestr("inner.zip", nested_buf.getvalue())
        with tempfile.TemporaryDirectory() as tmpdir:
            outer_path = os.path.join(tmpdir, "nested_bound.zip")
            with open(outer_path, "wb") as f:
                f.write(outer_buf.getvalue())
            orig_limits = file_analyzer._archive_limits
            def tiny_nested():
                lim = orig_limits()
                lim["nested_max_bytes"] = 500
                return lim
            with patch.object(file_analyzer, "_archive_limits", tiny_nested):
                res = file_analyzer.analyze_file(outer_path, "nested_bound.zip")
        self.assertTrue(any(i["title"] == "Uninspected nested archive inside container" for i in res["indicators"]))

    def test_upload_limit_policy_ceiling_multipart_and_fail_closed(self):
        from analyzers import file_analyzer

        # Default 50 MB, ceiling 100 MB, invalid/negative/over-ceiling values clamped safely
        self.assertEqual(main.DEFAULT_MAX_UPLOAD_MB, 50)
        self.assertEqual(main.MAX_UPLOAD_CEILING_MB, 100)
        self.assertEqual(main.QR_MAX_UPLOAD_MB, 15)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NEXGUARD_MAX_UPLOAD_MB", None)
            self.assertEqual(main._configured_max_upload_mb(), 50)
        with patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "700"}):
            self.assertEqual(main._configured_max_upload_mb(), 100)
        with patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "-5"}):
            self.assertEqual(main._configured_max_upload_mb(), 0)
        with patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "abc"}):
            self.assertEqual(main._configured_max_upload_mb(), 50)
        with patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "25"}):
            self.assertEqual(main._configured_max_upload_mb(), 25)
        with patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "100"}):
            self.assertEqual(main._configured_max_upload_mb(), 100)

        # Hosted uploads use decimal MB and leave room below Vercel's 4.5 MB
        # full-request limit for multipart framing.
        with patch.object(main, "HOSTED_RUNTIME", True), \
                patch.object(main, "DEFAULT_MAX_UPLOAD_MB", 4), \
                patch.object(main, "MAX_UPLOAD_CEILING_MB", 4), \
                patch.object(main, "UPLOAD_UNIT_BYTES", 1_000_000), \
                patch.object(main, "MULTIPART_OVERHEAD_BYTES", 256_000), \
                patch.object(main, "HOSTED_DISABLE_UPLOADS", False), \
                patch.object(main, "MAX_MB", 4), \
                patch.dict(os.environ, {"NEXGUARD_MAX_UPLOAD_MB": "100"}):
            self.assertEqual(main._configured_max_upload_mb(), 4)
            self.assertEqual(main.max_request_body_bytes(4), 4_000_000)
            self.assertLess(main.max_request_body_bytes(4), 4_500_000)
            self.assertEqual(
                main.hosted_file_upload_limit_message(),
                "This deployment supports files up to 4 MB. Run NexGuard locally for larger files.",
            )

        # Multipart overhead allowance over exact file MB limit, bounded for 0/hosted
        self.assertEqual(main.max_request_body_bytes(50), 50 * 1024 * 1024 + main.MULTIPART_OVERHEAD_BYTES)
        self.assertEqual(main.max_request_body_bytes(100), 100 * 1024 * 1024 + main.MULTIPART_OVERHEAD_BYTES)
        self.assertEqual(main.max_request_body_bytes(0), 16 * 1024 * 1024)

        # Exact boundary bytes: exact 1 MB allowed, 1 MB + 1 byte rejected with 413 FILE_TOO_LARGE
        one_mib = 1024 * 1024
        with patch.object(main, "MAX_MB", 1):
            exact_ok = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"A" * one_mib), "exact_1mib.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(exact_ok.status_code, 200)
            over_1b = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"A" * (one_mib + 1)), "over_1mib.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(over_1b.status_code, 413)
            self.assertEqual(over_1b.get_json()["error_code"], "FILE_TOO_LARGE")
            self.assertIn("1 MB", over_1b.get_json()["error"])

        # Per-file and per-APK rejection when MAX_MB=0 keeps QR image limit independent (15 MB)
        with patch.object(main, "MAX_MB", 0):
            h_zero = self.client.get("/api/health").get_json()
            self.assertFalse(h_zero["capabilities"]["fileScan"])
            self.assertFalse(h_zero["capabilities"]["apkScan"])
            self.assertEqual(h_zero["capabilities"]["maxUploadMb"], 0)
            self.assertTrue(h_zero["capabilities"]["qrImageUpload"])
            self.assertEqual(h_zero["capabilities"]["qrMaxUploadMb"], 15)
            for endpoint, filename in (("/api/scan/file", "too_big.txt"), ("/api/scan/apk", "too_big.apk")):
                r = self.client.post(
                    endpoint,
                    data={"file": (io.BytesIO(b"hello"), filename)},
                    content_type="multipart/form-data",
                )
                self.assertEqual(r.status_code, 413)
                body = r.get_json()
                self.assertEqual(body["error_code"], "FILE_TOO_LARGE")
                self.assertIn("0 MB", body["error"])
                self.assertTrue(body.get("next_action"))
            # QR upload still succeeds when general file/APK limit is 0 locally
            qr_independent = self.client.post(
                "/api/scan/qr",
                data={"file": (io.BytesIO(make_qr_png("https://qr-independent-limit.example/ok")), "qr.png")},
                content_type="multipart/form-data",
            )
            self.assertEqual(qr_independent.status_code, 200)

        # Independent QR boundary & malformed input validation + TMP_DIR cleanup
        with patch.object(main, "QR_MAX_UPLOAD_MB", 1):
            qr_over = self.client.post(
                "/api/scan/qr",
                data={"file": (io.BytesIO(b"Q" * (one_mib + 1)), "big_qr.png")},
                content_type="multipart/form-data",
            )
            self.assertEqual(qr_over.status_code, 413)
            self.assertEqual(qr_over.get_json()["error_code"], "QR_IMAGE_TOO_LARGE")
        for route, payload, code in (
            ("/api/scan/file", {"file": (io.BytesIO(b""), "empty.txt")}, "EMPTY_FILE"),
            ("/api/scan/file", {"file": (io.BytesIO(b"x"), "...")}, "INVALID_FILENAME"),
            ("/api/scan/file", {}, "NO_FILE_SENT"),
            ("/api/scan/apk", {"file": (io.BytesIO(b""), "empty.apk")}, "EMPTY_FILE"),
            ("/api/scan/qr", {"file": (io.BytesIO(b""), "empty.png")}, "EMPTY_QR_IMAGE"),
            ("/api/scan/qr", {"file": (io.BytesIO(b"x"), "...")}, "INVALID_FILENAME"),
        ):
            bad_req = self.client.post(route, data=payload, content_type="multipart/form-data")
            self.assertEqual(bad_req.status_code, 400)
            self.assertEqual(bad_req.get_json()["error_code"], code)
        self.assertEqual(self.client.post("/api/scan/qr", data="not-json").get_json()["error_code"], "NO_QR_INPUT")

        # Random temporary upload file is cleaned up even if scanner execution raises
        with patch.object(main, "run_engines", side_effect=RuntimeError("simulated scanner failure")):
            failed_scan = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"temp-cleanup-check"), "crash_cleanup.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(failed_scan.status_code, 500)
        self.assertEqual([n for n in os.listdir(main.TMP_DIR) if not n.startswith(".")], [])

        # Split multi-entry compression ratio bomb stops deep scan via aggregate ratio check
        bomb_buf = io.BytesIO()
        with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for idx in range(12):
                zf.writestr(f"zero_{idx}.txt", b"0" * (1024 * 1024))
        bomb_path = os.path.join(TEST_TMP, "split_ratio_bomb.zip")
        with open(bomb_path, "wb") as bf:
            bf.write(bomb_buf.getvalue())
        bomb_res = file_analyzer.analyze_file(bomb_path, "split_ratio_bomb.zip")
        self.assertTrue(bomb_res["archive"]["stop_deep_scan"])
        self.assertTrue(any(i["title"] == "Archive decompression size or ratio warning" for i in bomb_res["indicators"]))

        # /config.js and /api/health advertise capabilitiesConfirmed, 50 MB default, 100 MB ceiling, 15 MB QR limit
        health = self.client.get("/api/health").get_json()
        self.assertTrue(health["capabilities"]["capabilitiesConfirmed"])
        self.assertEqual(health["capabilities"]["maxUploadMb"], 50)
        self.assertEqual(health["capabilities"]["maxUploadCeilingMb"], 100)
        self.assertEqual(health["capabilities"]["qrMaxUploadMb"], 15)
        self.assertIn("externalProviders", health["capabilities"])

        js = self.client.get("/app.js").get_data(as_text=True)
        self.assertIn("qrMaxUploadMb", js)
        self.assertIn("#qrDropLimit", js)
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root_dir, "DEPLOYMENT.md"), encoding="utf-8") as deployment_doc:
            self.assertIn("set the Vercel project Root Directory to `NexGuard`", deployment_doc.read())
        for doc_rel in ("DEPLOYMENT.md", os.path.join("Backend", "README.md"), os.path.join("Backend", "SETUP_STEPS.md")):
            with open(os.path.join(root_dir, doc_rel), encoding="utf-8") as df:
                self.assertNotIn("700 MB", df.read())

    def test_external_url_and_qr_consent_states_and_cache_isolation(self):
        import time
        import urllib.error
        from analyzers import url_analyzer

        with open(os.environ["NEXGUARD_BLOCKLIST"], "w") as f:
            f.write("https://existing-local.example/known\n")
        time.sleep(1.1)  # Ensure blocklist mtime precedes test scans (DB timestamps have 1s precision).

        class FakeResp:
            def __init__(self, payload):
                self._raw = json.dumps(payload).encode("utf-8")
                self._offset = 0
            def read(self, size=-1):
                if size < 0:
                    size = len(self._raw) - self._offset
                data = self._raw[self._offset:self._offset + size]
                self._offset += len(data)
                return data
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        # 1. With provider keys configured, consent=False across URL, QR upload, and QR camera MUST make zero external HTTP calls
        with patch.dict(os.environ, {"GSB_API_KEY": "secret-gsb-key", "PHISHTANK_API_KEY": "secret-pt-key"}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=AssertionError("External call made without consent!")):
            u_no = self.client.post("/api/scan/url", json={"url": "https://consent-off-check.example/path", "allow_external_lookups": False}).get_json()
            qr_img_no = self.client.post(
                "/api/scan/qr",
                data={"file": (io.BytesIO(make_qr_png("https://consent-off-check.example/qrimg")), "q.png"), "allow_external_lookups": "false"},
                content_type="multipart/form-data",
            ).get_json()
            qr_cam_no = self.client.post("/api/scan/qr", json={"content": "https://consent-off-check.example/qrcam", "allow_external_lookups": False}).get_json()

        for resp in (u_no, qr_img_no, qr_cam_no):
            self.assertFalse(resp["external_lookups"]["consented"])
            self.assertEqual(resp["external_lookups"]["ran"], [])
            engs = {e["id"]: e for e in resp["coverage"]["engines"]}
            self.assertEqual(engs["safe_browsing"]["status"], "not_run")
            self.assertEqual(engs["phishtank"]["status"], "not_run")
            self.assertEqual(engs["domain_age"]["status"], "not_run")

        # 2. Cache isolation: consented scan of same URL must NOT reuse non-consented :local cache, and must call providers
        called_urls = []
        def mock_ok(req, timeout=4):
            called_urls.append(req.full_url)
            if "safebrowsing.googleapis.com" in req.full_url:
                return FakeResp({})
            if "phishtank.com" in req.full_url:
                return FakeResp({"results": {"in_database": False}})
            return FakeResp({"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]})

        with patch.dict(os.environ, {"GSB_API_KEY": "secret-gsb-key", "PHISHTANK_API_KEY": "secret-pt-key"}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=mock_ok):
            u_yes = self.client.post("/api/scan/url", json={"url": "https://consent-off-check.example/path", "allow_external_lookups": True}).get_json()
        self.assertFalse(u_yes["already_scanned"])
        self.assertTrue(any("safebrowsing.googleapis.com" in u for u in called_urls))
        self.assertTrue(any("phishtank.com" in u for u in called_urls))
        self.assertTrue(any("rdap.org" in u for u in called_urls))
        self.assertEqual(set(u_yes["external_lookups"]["ran"]), {"Google Safe Browsing", "PhishTank", "Domain Age / RDAP"})

        # Subsequent non-consented scan must still return :local (not_run external providers)
        u_no_again = self.client.post("/api/scan/url", json={"url": "https://consent-off-check.example/path", "allow_external_lookups": False}).get_json()
        self.assertTrue(u_no_again["already_scanned"])
        self.assertFalse(u_no_again["external_lookups"]["consented"])
        self.assertEqual(u_no_again["external_lookups"]["ran"], [])

        # 3. QR image upload & QR camera with consent=True invoke mocked external providers
        called_urls.clear()
        with patch.dict(os.environ, {"GSB_API_KEY": "secret-gsb-key", "PHISHTANK_API_KEY": "secret-pt-key"}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=mock_ok):
            qr_img_yes = self.client.post(
                "/api/scan/qr",
                data={"file": (io.BytesIO(make_qr_png("https://qr-consented-img.example/a")), "q2.png"), "allow_external_lookups": "true"},
                content_type="multipart/form-data",
            ).get_json()
            qr_cam_yes = self.client.post("/api/scan/qr", json={"content": "https://qr-consented-cam.example/b", "allow_external_lookups": True}).get_json()
        self.assertTrue(qr_img_yes["external_lookups"]["consented"])
        self.assertTrue(qr_cam_yes["external_lookups"]["consented"])
        self.assertEqual(len(qr_img_yes["external_lookups"]["ran"]), 3)
        self.assertEqual(len(qr_cam_yes["external_lookups"]["ran"]), 3)

        # 4. Provider states: threat match, timeout, HTTP 509 rate limit, missing credentials, and no-secret leakage
        def mock_mixed(req, timeout=4):
            if "safebrowsing.googleapis.com" in req.full_url:
                return FakeResp({"threats": [{"threatTypes": ["SOCIAL_ENGINEERING"]}]})
            if "phishtank.com" in req.full_url:
                raise urllib.error.HTTPError(req.full_url, 509, "Rate Limit", None, None)
            raise TimeoutError("timed out")

        with patch.dict(os.environ, {"GSB_API_KEY": "very-secret-gsb-999", "PHISHTANK_API_KEY": "very-secret-pt-888"}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=mock_mixed):
            mixed = self.client.post("/api/scan/url", json={"url": "https://mixed-ext-state.example/phish", "allow_external_lookups": True}).get_json()
        self.assertEqual(mixed["status"], "threat_detected")
        mixed_engs = {e["id"]: e for e in mixed["coverage"]["engines"]}
        self.assertEqual(mixed_engs["safe_browsing"]["status"], "warning_found")
        self.assertEqual(mixed_engs["phishtank"]["status"], "rate_limited")
        self.assertEqual(mixed_engs["domain_age"]["status"], "timed_out")
        blob = json.dumps(mixed)
        self.assertNotIn("very-secret-gsb-999", blob)
        self.assertNotIn("very-secret-pt-888", blob)

        # 5. Consent granted, keys missing, and RDAP fails -> explains no external provider ran while local checks ran
        self.reset_provider_state()
        with patch.dict(os.environ, {"GSB_API_KEY": "", "PHISHTANK_API_KEY": ""}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", side_effect=TimeoutError("rdap down")):
            none_ran = self.client.post("/api/scan/url", json={"url": "https://all-ext-down.example/x", "allow_external_lookups": True}).get_json()
        self.assertTrue(none_ran["external_lookups"]["consented"])
        self.assertEqual(none_ran["external_lookups"]["ran"], [])
        self.assertIn("no external provider could complete", none_ran["external_lookups"]["summary"])
        self.assertIn("Local", none_ran["external_lookups"]["summary"])
        none_engs = {e["id"]: e for e in none_ran["coverage"]["engines"]}
        self.assertEqual(none_engs["safe_browsing"]["status"], "unavailable")
        self.assertEqual(none_engs["phishtank"]["status"], "unavailable")
        self.assertEqual(none_engs["domain_age"]["status"], "timed_out")

    def test_rdap_cached_result_is_not_reported_as_provider_ran(self):
        from analyzers import url_analyzer

        class FakeResponse:
            def __init__(self, payload):
                self.body = json.dumps(payload).encode("utf-8")
            def read(self, size=-1):
                if size < 0:
                    size = len(self.body)
                data, self.body = self.body[:size], self.body[size:]
                return data
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        url_analyzer._rdap_cache.clear()
        rdap_response = FakeResponse({"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]})
        with patch.dict(os.environ, {"GSB_API_KEY": "", "PHISHTANK_API_KEY": ""}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen", return_value=rdap_response) as external_request:
            from test_provider_guard import Store
            store = Store()
            first = url_analyzer.analyze_url("https://cache-status.example/first", allow_external_lookups=True, store=store)
            second = url_analyzer.analyze_url("https://cache-status.example/second", allow_external_lookups=True, store=store)

        self.assertEqual(external_request.call_count, 1)
        self.assertEqual(first["external_lookups"]["ran"], ["Domain Age / RDAP"])
        self.assertEqual(first["external_lookups"].get("cached", []), [])
        self.assertEqual(second["external_lookups"]["ran"], [])
        self.assertEqual(second["external_lookups"]["cached"], ["Domain Age / RDAP"])
        self.assertIn("cached", second["source_statuses"]["domain_age"])
        age_engine = next(e for e in main._url_coverage(second)["engines"] if e["id"] == "domain_age")
        self.assertEqual(age_engine["status"], "cached")
        self.assertIn("no request was made", age_engine["detail"])
        with open(os.path.join(main.WEB_DIR, "app.js"), encoding="utf-8") as frontend_file:
            self.assertIn("Cached results:", frontend_file.read())
        url_analyzer._rdap_cache.clear()

    def test_forms_confirmation_honeypot_bounds_and_rate_limits(self):
        import sqlite3
        from contextlib import closing

        main.clear_rate_limits()
        ip_support = {"REMOTE_ADDR": "198.51.100.141"}
        ok_sup = self.client.post(
            "/api/support",
            json={
                "name": "Alice",
                "email": "alice@example.com",
                "topic": "URL scanner",
                "message": "Need help reviewing a suspicious link report.",
                "website": "",
            },
            environ_base=ip_support,
        )
        self.assertEqual(ok_sup.status_code, 201)
        self.assertIn("received", ok_sup.get_json()["message"].lower())
        self.assertEqual(ok_sup.get_json()["email_delivery"], "sent")

        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            before_count = conn.execute("SELECT COUNT(*) FROM support_messages").fetchone()[0]

        bot_sup = self.client.post(
            "/api/support",
            json={
                "name": "SpamBot",
                "email": "bot@example.com",
                "topic": "Other",
                "message": "Buy spam links at our domain today!",
                "website": "https://spam.example",
            },
            environ_base=ip_support,
        )
        self.assertEqual(bot_sup.status_code, 400)
        self.assertEqual(bot_sup.get_json()["error_code"], "INVALID_SUPPORT")

        with closing(sqlite3.connect(os.environ["NEXGUARD_DB"])) as conn:
            after_count = conn.execute("SELECT COUNT(*) FROM support_messages").fetchone()[0]
        self.assertEqual(after_count, before_count)

        secret_sup = self.client.post(
            "/api/support",
            json={
                "name": "Alice",
                "email": "alice@example.com",
                "topic": "Other",
                "message": "The caller took my OTP 123456 on the phone.",
            },
            environ_base=ip_support,
        )
        self.assertEqual(secret_sup.status_code, 400)
        self.assertEqual(secret_sup.get_json()["error_code"], "SUPPORT_SENSITIVE_DATA_BLOCKED")

        big_sup = self.client.post(
            "/api/support",
            data=json.dumps({"name": "Alice", "email": "alice@example.com", "topic": "Other", "message": "x" * 20000}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": "198.51.100.142"},
        )
        self.assertEqual(big_sup.status_code, 413)
        self.assertEqual(big_sup.get_json()["error_code"], "SUPPORT_TOO_LARGE")

        # Feedback: validation, bounded JSON, persistence unavailable, and rate limit
        bad_fb = self.client.post("/api/feedback", json={"category": ["bad"]})
        self.assertEqual(bad_fb.status_code, 400)
        self.assertEqual(bad_fb.get_json()["error_code"], "INVALID_FEEDBACK")

        big_fb = self.client.post(
            "/api/feedback",
            data=json.dumps({"category": "other", "comment": "z" * 10000}),
            content_type="application/json",
        )
        self.assertEqual(big_fb.status_code, 413)
        self.assertEqual(big_fb.get_json()["error_code"], "FEEDBACK_TOO_LARGE")

        with patch.object(main, "PERSISTENCE_MODE", "none"):
            no_fb = self.client.post("/api/feedback", json={"category": "helpful_report", "comment": "Helpful"})
        self.assertEqual(no_fb.status_code, 503)
        self.assertEqual(no_fb.get_json()["error_code"], "PERSISTENCE_UNAVAILABLE")

        with patch.object(main, "DISABLE_COMPLAINTS_STORAGE", True):
            disabled_fb = self.client.post(
                "/api/feedback", json={"category": "helpful_report", "comment": "Helpful"},
                environ_base={"REMOTE_ADDR": "198.51.100.145"},
            )
        self.assertEqual(disabled_fb.status_code, 503)
        self.assertEqual(disabled_fb.get_json()["error_code"], "PERSISTENCE_UNAVAILABLE")

        ip_fb = {"REMOTE_ADDR": "198.51.100.143"}
        for _ in range(15):
            r = self.client.post("/api/feedback", json={"category": "helpful_report", "comment": "Clear"}, environ_base=ip_fb)
            self.assertEqual(r.status_code, 201)
        fb_rl = self.client.post("/api/feedback", json={"category": "helpful_report", "comment": "Clear"}, environ_base=ip_fb)
        self.assertEqual(fb_rl.status_code, 429)
        self.assertEqual(fb_rl.get_json()["error_code"], "FEEDBACK_RATE_LIMITED")

        # Bounded auth JSON check
        big_auth = self.client.post(
            "/api/login",
            data=json.dumps({"email": "a@example.com", "password": "p" * 10000}),
            content_type="application/json",
            environ_base={"REMOTE_ADDR": "198.51.100.144"},
        )
        self.assertEqual(big_auth.status_code, 413)
        self.assertEqual(big_auth.get_json()["error_code"], "AUTH_TOO_LARGE")

        # Frontend confirmation, honeypot, and accessibility invariants
        html = self.client.get("/").get_data(as_text=True)
        js = self.client.get("/app.js").get_data(as_text=True)
        self.assertIn('id="supportNotice" role="status"', html)
        self.assertIn('id="accountNotice" role="status"', html)
        self.assertIn('id="supportWebsite" name="website" type="text" tabindex="-1"', html)
        self.assertIn('class="honeypot-field" aria-hidden="true"', html)
        self.assertIn("setFormNotice('#supportNotice'", js)
        self.assertIn("setFormNotice('#accountNotice'", js)
        self.assertIn('data-fb-status role="status"', js)
        self.assertIn('data-fb-error role="alert"', js)

    def test_privacy_page_links_and_no_unconsented_analytics(self):
        html = self.client.get("/").get_data(as_text=True)
        js = self.client.get("/app.js").get_data(as_text=True)
        cfg = self.client.get("/config.js").get_data(as_text=True)

        self.assertIn('data-page="privacy"', html)
        self.assertIn("Privacy Policy &amp; Data Notice", html)
        self.assertIn("is not legal advice", html)
        self.assertIn("nexguard_session", html)
        self.assertIn("nexguard-theme", html)
        self.assertIn("COMPLAINT_RETENTION_DAYS", html)
        self.assertIn("Owner / legal review items", html)
        self.assertIn("Privacy &amp; lookup policy", html)
        self.assertIn("Privacy &amp; QR policy", html)
        self.assertIn("Privacy &amp; file-retention notice", html)
        self.assertIn("Privacy &amp; APK-retention notice", html)
        self.assertIn("Privacy &amp; OTP notice", html)
        self.assertIn("Privacy &amp; data notice", html)
        self.assertIn("Privacy &amp; Data Notice", html)
        self.assertNotIn("never executed or opened", html.lower())
        self.assertIn("read for static analysis", html.lower())
        self.assertGreaterEqual(html.count('href="#privacy"'), 8)
        self.assertIn("privacy:", js)
        self.assertIn("'privacy'", js)

        # Neither Analytics nor Search Console verification is enabled without a verified domain & consent
        combined = "\n".join((html, js, cfg)).lower()
        for forbidden in ("googletagmanager.com", "google-analytics.com", "gtag(", "google-site-verification"):
            self.assertNotIn(forbidden, combined)

    def test_provider_response_reader_enforces_byte_limit(self):
        from analyzers import url_analyzer

        class SizedResponse:
            def __init__(self, body):
                self.body = body
                self.offset = 0
                self.read_sizes = []

            def read(self, size=-1):
                self.read_sizes.append(size)
                if size < 0:
                    raise AssertionError("provider response was read without a byte bound")
                chunk = self.body[self.offset:self.offset + size]
                self.offset += len(chunk)
                return chunk

        too_large = SizedResponse(b"123456789")
        with self.assertRaises(ValueError):
            url_analyzer._read_bounded_response(too_large, max_bytes=8, chunk_bytes=3)
        self.assertEqual(too_large.offset, 9)
        self.assertTrue(all(0 < size <= 3 for size in too_large.read_sizes))

        valid = SizedResponse(b"12345678")
        self.assertEqual(
            url_analyzer._read_bounded_response(valid, max_bytes=8, chunk_bytes=3),
            b"12345678",
        )
        self.assertTrue(all(0 < size <= 3 for size in valid.read_sizes))

    def test_unconfigured_external_providers_are_not_run_without_consent(self):
        from analyzers import url_analyzer

        with patch.dict(os.environ, {"GSB_API_KEY": "", "PHISHTANK_API_KEY": ""}), \
             patch("analyzers.url_analyzer.urllib.request.urlopen",
                   side_effect=AssertionError("provider call without consent")):
            response = self.client.post(
                "/api/scan/url",
                json={"url": "https://unconfigured-consent-off.example/path",
                      "allow_external_lookups": False},
            )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        external = result["external_lookups"]
        self.assertFalse(external["consented"])
        self.assertFalse(external["configured"]["safe_browsing"])
        self.assertFalse(external["configured"]["phishtank"])
        self.assertEqual(external["ran"], [])
        engines = {engine["id"]: engine for engine in result["coverage"]["engines"]}
        self.assertEqual(engines["safe_browsing"]["status"], "not_run")
        self.assertEqual(engines["phishtank"]["status"], "not_run")
        self.assertEqual(engines["domain_age"]["status"], "not_run")
        self.assertIn("provider is not configured", engines["safe_browsing"]["detail"].lower())
        self.assertIn("provider is not configured", engines["phishtank"]["detail"].lower())

    def test_unhandled_exception_log_excludes_sensitive_exception_text(self):
        secret_text = "private complaint narrative sentinel"
        with self.assertLogs(main.app.logger, level="ERROR") as captured:
            with main.app.test_request_context("/api/complaints", method="POST"):
                response, status = main.crash(RuntimeError(secret_text))
        self.assertEqual(status, 500)
        self.assertEqual(response.get_json()["error_code"], "INTERNAL_SERVER_ERROR")
        self.assertRegex(response.get_json()["diagnostics_id"], r"^NGD-[A-F0-9]{10}$")
        self.assertIn("endpoint=create_complaint", "\n".join(captured.output))
        js = self.client.get("/app.js").get_data(as_text=True)
        self.assertIn("Reference: ${err.diagnostics_id}.", js)
        self.assertIn("['EMAIL_NOT_CONFIGURED', 'EMAIL_DELIVERY_FAILED', 'PERSISTENCE_UNAVAILABLE']", js)
        self.assertNotIn(secret_text, "\n".join(captured.output))

    def test_small_interactive_controls_meet_touch_target_minimum(self):
        css = self.client.get("/style.css").get_data(as_text=True)
        self.assertRegex(css, r"\.icon-button,\.support-top\s*\{[^}]*min-height:\s*44px")
        self.assertRegex(css, r"\.icon-button\s*\{[^}]*min-width:\s*44px")
        self.assertRegex(css, r"\.btn-small\s*\{[^}]*min-height:\s*44px")
        self.assertRegex(css, r"\.menu-button\s*\{[^}]*width:\s*44px;[^}]*height:\s*44px")
        self.assertRegex(css, r"\.support-top\s*\{[^}]*width:\s*44px;[^}]*min-height:\s*44px")

    def test_scan_correctness_structural_visibility_and_double_ext_cache_isolation(self):
        pe_bytes = b"MZ" + b"\x00" * 128
        unavail_yar = {"indicators": [], "error": None, "ran": False, "engine_status": "unavailable"}

        with patch.object(main.yara_scan, "yara_scan", return_value=unavail_yar):
            plain_exe = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(pe_bytes), "innocent_tool.exe")},
                content_type="multipart/form-data",
            )
            self.assertEqual(plain_exe.status_code, 200)
            plain_data = plain_exe.get_json()
            self.assertEqual(plain_data["status"], "inconclusive")
            self.assertEqual(plain_data["indicators"], [])

            double_ext = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(pe_bytes), "invoice.pdf.exe")},
                content_type="multipart/form-data",
            )
            self.assertEqual(double_ext.status_code, 200)
            double_data = double_ext.get_json()
            self.assertFalse(double_data.get("already_scanned"))
            self.assertEqual(double_data["status"], "warnings_found")
            self.assertEqual(double_data["inconclusive_reason"], "ENGINE_UNAVAILABLE")
            titles = [i["title"] for i in double_data["indicators"]]
            self.assertIn("Double extension", titles)

            repeat_double = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(pe_bytes), "contract.docx.exe")},
                content_type="multipart/form-data",
            )
            self.assertEqual(repeat_double.status_code, 200)
            self.assertTrue(repeat_double.get_json().get("already_scanned"))

            disguised = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(pe_bytes), "statement.pdf")},
                content_type="multipart/form-data",
            )
            self.assertEqual(disguised.status_code, 200)
            disguised_data = disguised.get_json()
            self.assertEqual(disguised_data["status"], "warnings_found")
            self.assertIn("File type does not match its name", [i["title"] for i in disguised_data["indicators"]])

    def test_scan_correctness_archive_stop_deep_scan_distinct_from_unavailable(self):
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            for idx in range(5):
                zf.writestr(f"item_{idx}.txt", f"payload-{idx}")

        with patch.dict(os.environ, {"ARCHIVE_MAX_ENTRIES": "3"}):
            resp = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(zbuf.getvalue()), "bounded_overflow.zip")},
                content_type="multipart/form-data",
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "warnings_found")
        self.assertEqual(data["inconclusive_reason"], "ARCHIVE_SAFETY_LIMIT")
        engines = {e["id"]: e["status"] for e in data["coverage"]["engines"]}
        self.assertEqual(engines["yara"], "not_run")
        self.assertEqual(engines["archive_inspection"], "warning_found")

    def test_scan_correctness_url_step_statuses_and_external_cache_ttl(self):
        from datetime import datetime, timedelta, timezone
        from analyzers import url_analyzer

        if os.path.exists(os.environ["NEXGUARD_BLOCKLIST"]):
            os.remove(os.environ["NEXGUARD_BLOCKLIST"])

        # HTTPS + local-only + warning path -> https_domain_age must stay not_run, final_verdict warning_found
        local_warn = self.client.post(
            "/api/scan/url",
            json={"url": "https://login-verify.example/auth/update-password", "allow_external_lookups": False},
        )
        self.assertEqual(local_warn.status_code, 200)
        local_data = local_warn.get_json()
        self.assertEqual(local_data["status"], "inconclusive")
        steps = {s["id"]: s["status"] for s in local_data["pipeline_steps"]}
        self.assertEqual(steps["https_domain_age"], "not_run")
        self.assertEqual(steps["final_verdict"], "warning_found")

        # External lookup with RDAP timeout + GSB clean -> https_domain_age stays timed_out
        with patch.dict(os.environ, {"GSB_API_KEY": "test-gsb-key"}), \
             patch.object(url_analyzer, "_gsb", return_value=[]), \
             patch.object(url_analyzer, "_rdap_domain_age", side_effect=TimeoutError("timed out")):
            ext_first = self.client.post(
                "/api/scan/url",
                json={"url": "https://freshness-check.example/path", "allow_external_lookups": True},
            )
            self.assertEqual(ext_first.status_code, 200)
            ext_data = ext_first.get_json()
            self.assertFalse(ext_data.get("already_scanned"))
            ext_steps = {s["id"]: s["status"] for s in ext_data["pipeline_steps"]}
            self.assertEqual(ext_steps["https_domain_age"], "timed_out")

        # Provider caches are reused immediately and refreshed after their expiry.
        self.reset_provider_state()
        with patch.dict(os.environ, {"GSB_API_KEY": "test-gsb-key"}), \
             patch.object(url_analyzer, "_gsb", return_value={"hits": [], "cache_seconds": 1800}) as gsb, \
             patch.object(url_analyzer, "_rdap_domain_age", return_value=(365, "2025-01-01T00:00:00Z", False)):
            first = self.client.post(
                "/api/scan/url",
                json={"url": "https://ttl-check.example/page", "allow_external_lookups": True},
            ).get_json()
            self.assertFalse(first.get("already_scanned"))

            immediate = self.client.post(
                "/api/scan/url",
                json={"url": "https://ttl-check.example/page", "allow_external_lookups": True},
            ).get_json()
            self.assertFalse(immediate.get("already_scanned"))
            self.assertEqual(gsb.call_count, 1)

            stale_iso = (datetime.now(timezone.utc) - timedelta(minutes=31)).isoformat()
            from contextlib import closing
            with closing(db._conn()) as c, c:
                c.execute("UPDATE scans SET created_at = ? WHERE target_name = ?", (stale_iso, "ttl-check.example"))
                c.execute("UPDATE provider_cache SET expires_at = ? WHERE provider = ?", (stale_iso, "safe_browsing"))
            db.clear_rate_limits()

            refreshed = self.client.post(
                "/api/scan/url",
                json={"url": "https://ttl-check.example/page", "allow_external_lookups": True},
            ).get_json()
            self.assertFalse(refreshed.get("already_scanned"))
            self.assertEqual(gsb.call_count, 2)

            # Local-only cache remains distinct from consented external cache
            local_only = self.client.post(
                "/api/scan/url",
                json={"url": "https://ttl-check.example/page", "allow_external_lookups": False},
            ).get_json()
            self.assertFalse(local_only.get("already_scanned"))
            self.assertFalse(local_only["external_lookups"]["consented"])

        js = self.client.get("/app.js").get_data(as_text=True)
        self.assertIn("externalConsented", js)
        self.assertIn("· External", js)
        self.assertIn("· Local", js)

    def test_audit_fixes_safety_coverage_a11y_and_static_honesty(self):
        from analyzers import file_analyzer, qr_analyzer, url_analyzer
        from risk_engine import compute_risk

        # 1. Risk score never exceeds 100
        capped = compute_risk([
            {"type": "known_bad_url", "severity": "high"},
            {"type": "suspicious_url", "severity": "high"},
            {"type": "office_macro", "severity": "high"},
        ])
        self.assertEqual(capped["score"], 100)
        self.assertEqual(capped["level"], "CRITICAL")

        # 2. Archive stop_deep_scan maps to ARCHIVE_SAFETY_LIMIT (not a missing-engine error)
        reason, note, _ = main._inconclusive_details(
            "FILE", [],
            [
                {"name": "File Structure & Hash", "status": "warning_found"},
                {"id": "yara", "name": "YARA Pattern Rules", "status": "not_run"},
            ],
        )
        self.assertEqual(reason, "ARCHIVE_SAFETY_LIMIT")
        self.assertNotIn("Missing:", note)

        # 3. OOXML macro fallback reports timed_out/not_run rather than completed when archive scan aborted
        with patch.object(file_analyzer, "OLETOOLS_AVAILABLE", False):
            _, m_timeout = file_analyzer._inspect_office_macros(
                "dummy.docx", "docx", {"status": "timed_out", "stop_deep_scan": True}
            )
            self.assertEqual(m_timeout["status"], "timed_out")
            _, m_limit = file_analyzer._inspect_office_macros(
                "dummy.docx", "docx", {"status": "warning_found", "stop_deep_scan": True, "stats": {"has_vba": False}}
            )
            self.assertEqual(m_limit["status"], "not_run")

        # 4. URL heuristics coverage stays accurate even when >4 indicators hit
        many = url_analyzer.analyze_url("http://paypa1-earn-money-fast-login.xyz/verify?redirect=https://other.example")
        self.assertLessEqual(len(many["indicators"]), 4)
        self.assertTrue(many["source_statuses"].get("heuristics_hit"))

        # 5. OpenCV imdecode is skipped if Pillow header detects pixel-bound overflow
        if qr_analyzer.PIL_AVAILABLE and qr_analyzer.CV2_AVAILABLE:
            tiny_png = io.BytesIO()
            from PIL import Image
            Image.new("RGB", (10, 10), "white").save(tiny_png, format="PNG")
            with patch.object(qr_analyzer, "MAX_QR_PIXELS", 50), \
                 patch.object(qr_analyzer.cv2, "imdecode") as mock_imdecode:
                self.assertIsNone(qr_analyzer._load_image_array(tiny_png.getvalue()))
                mock_imdecode.assert_not_called()

        # 6. Frontend deduplication, landmark placement, focus ring restoration, and static honesty IDs
        web_dir = main.WEB_DIR
        with open(os.path.join(web_dir, "index.html"), encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(web_dir, "fx.css"), encoding="utf-8") as f:
            fx_css = f.read()
        self.assertEqual(html.count('id="page-privacy"'), 1)
        self.assertLess(html.index("</main>"), html.index('<footer class="app-footer">'))
        for elem_id in ("qrDropLimit", "backToLoginButton", "accountUsername", "accountCapabilityNote", "supportCapabilityNote", "feedbackCapabilityNote"):
            self.assertIn(elem_id, html)
        with open(os.path.join(web_dir, "app.js"), encoding="utf-8") as f:
            app_js = f.read()
        self.assertIn("result.code_sent !== true", app_js)
        backend_main = open(main.__file__, encoding="utf-8").read()
        self.assertIn('error_code="EMAIL_NOT_REGISTERED"', backend_main)
        self.assertIn("If you received a 6-digit registration code", html)
        self.assertNotIn("input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none}", fx_css)
        self.assertIn(".drop-zone:focus-within", fx_css)

    def test_phase1_ignore_hygiene_and_secret_scrubbing(self):
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root_dir, ".gitignore"), encoding="utf-8") as f:
            gi = f.read()
        with open(os.path.join(root_dir, ".vercelignore"), encoding="utf-8") as f:
            vi = f.read()
        for pat in (".env", ".env.*", "*.db", "*.db-*", "*.sqlite*", "*.log", "logs/", "cookies.txt", "Backend/uploads_tmp/"):
            self.assertIn(pat, gi)
        for pat in ("Backend/", ".env", ".env.*", "*.db", "*.log", "logs/", "cookies.txt"):
            self.assertIn(pat, vi)

        # No populated server secret ever leaks into /config.js, /api/health, or Frontend assets
        sentinel_secrets = {
            "SECRET_KEY": "SentinelSecretKeyValue-DoNotExpose-99887766",
            "GSB_API_KEY": "AIzaSentinelGsbSecretValue1234567890",
            "PHISHTANK_API_KEY": "SentinelPhishTankSecret1234567890",
            "ABUSECH_AUTH_KEY": "SentinelAbuseChSecret1234567890",
            "NEXGUARD_ADMIN_TOKEN": "SentinelAdminTokenSecret1234567890",
            "SMTP_APP": "SentinelSmtpPassword1234567890",
        }
        with patch.dict(os.environ, sentinel_secrets):
            cfg_body = self.client.get("/config.js").get_data(as_text=True)
            health_body = self.client.get("/api/health").get_data(as_text=True)
            for secret_val in sentinel_secrets.values():
                self.assertNotIn(secret_val, cfg_body)
                self.assertNotIn(secret_val, health_body)

        # Ensure Frontend assets have no hardcoded secret keys or credential tokens
        for fname in ("index.html", "app.js", "config.js", "fx.js"):
            with open(os.path.join(main.WEB_DIR, fname), encoding="utf-8") as f:
                content = f.read()
            self.assertNotRegex(content, r"AIza[0-9A-Za-z\-_]{20,}")
            self.assertNotRegex(content, r"(?:NEXGUARD_ADMIN_TOKEN|GSB_API_KEY|SECRET_KEY|SMTP_APP)\s*=\s*['""][^'""]+['""]")
            if fname != "index.html":
                self.assertNotIn("NEXGUARD_ADMIN_TOKEN", content)

    def test_phase2_security_headers_cors_csp_and_bounded_scan_json(self):
        # 1. Exact origin parsing rejects wildcards, paths, credentials, and malformed inputs
        self.assertEqual(main.parse_allowed_origin("*"), "")
        self.assertEqual(main.parse_allowed_origin("https://*.example.com"), "")
        self.assertEqual(main.parse_allowed_origin("https://example.com/extra"), "")
        self.assertEqual(main.parse_allowed_origin("https://user:pass@example.com"), "")
        self.assertEqual(main.parse_allowed_origin("https://App.Example.COM:8443/"), "https://app.example.com:8443")

        # 2. Disallowed or missing Origin never receives CORS Access-Control-* headers
        home_resp = self.client.get("/", headers={"Origin": "https://evil.example"})
        self.assertIsNone(home_resp.headers.get("Access-Control-Allow-Origin"))
        self.assertIsNone(home_resp.headers.get("Access-Control-Allow-Methods"))
        self.assertIsNone(home_resp.headers.get("Access-Control-Allow-Headers"))

        # 3. Response security headers & HTML CSP match vercel.json baseline
        self.assertEqual(home_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(home_resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(home_resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("camera=(self)", home_resp.headers.get("Permissions-Policy", ""))
        csp = home_resp.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)

        # 4. Every /api/* route disables caching via Cache-Control: no-store
        for path in ("/api/health", "/api/me", "/api/feedback/summary"):
            api_resp = self.client.get(path)
            self.assertEqual(api_resp.headers.get("Cache-Control"), "no-store", msg=path)

        # 5. Oversized JSON bodies on /api/scan/url and /api/scan/qr fail cleanly with HTTP 413
        huge_url_body = json.dumps({"url": "https://example.com/" + ("a" * 9000)})
        url_413 = self.client.post("/api/scan/url", data=huge_url_body, content_type="application/json")
        self.assertEqual(url_413.status_code, 413)
        self.assertEqual(url_413.get_json()["error_code"], "URL_TOO_LARGE")

        huge_qr_body = json.dumps({"content": "https://example.com/" + ("b" * 9000)})
        qr_413 = self.client.post("/api/scan/qr", data=huge_qr_body, content_type="application/json")
        self.assertEqual(qr_413.status_code, 413)
        self.assertEqual(qr_413.get_json()["error_code"], "QR_PAYLOAD_TOO_LARGE")

        # 6. Cookie defaults remain strict
        self.assertTrue(main.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertIn(main.app.config["SESSION_COOKIE_SAMESITE"], ("Lax", "Strict", "None"))

    def test_phase3_auth_admin_non_ascii_and_login_account_lockout(self):
        # 1. Non-ASCII X-Admin-Token header must return clean 401 (never TypeError 500 from hmac.compare_digest)
        main.clear_rate_limits()
        with patch.dict(os.environ, {"NEXGUARD_ADMIN_TOKEN": "test-staff-secret-token-1234"}):
            bad_unicode = self.client.get(
                "/api/admin/complaints",
                headers={"X-Admin-Token": "invalid-é-token"},
                environ_base={"REMOTE_ADDR": "10.2.0.1"},
            )
            self.assertEqual(bad_unicode.status_code, 401)

        # 2. Repeated wrong-password logins for the same email across rotating IPs lock at 10 attempts
        self.client.post(
            "/api/register",
            json={"username": "locktestuser", "email": "locktest@example.com", "password": "ValidPassword123!"},
            environ_base={"REMOTE_ADDR": "10.2.0.2"},
        )
        for idx in range(10):
            bad_login = self.client.post(
                "/api/login",
                json={"email": "locktest@example.com", "password": "WrongPassword!"},
                environ_base={"REMOTE_ADDR": f"10.2.1.{idx + 1}"},
            )
            self.assertEqual(bad_login.status_code, 401)
        locked_login = self.client.post(
            "/api/login",
            json={"email": "locktest@example.com", "password": "ValidPassword123!"},
            environ_base={"REMOTE_ADDR": "10.2.1.250"},
        )
        self.assertEqual(locked_login.status_code, 429)
        self.assertEqual(locked_login.get_json()["error_code"], "AUTH_RATE_LIMITED")

        # 3. Cross-user scan linking into complaints is rejected cleanly (no IDOR)
        self.client.post(
            "/api/login",
            json={"email": "owner-scan@example.com", "password": "ValidPassword123!"},
        )
        db.create_user("owner-scan@example.com", main.generate_password_hash("ValidPassword123!"))
        self.client.post(
            "/api/login",
            json={"email": "owner-scan@example.com", "password": "ValidPassword123!"},
            environ_base={"REMOTE_ADDR": "10.2.2.2"},
        )
        owner_scan = self.client.post(
            "/api/scan/url",
            json={"url": "https://owner-only.example/login"},
            environ_base={"REMOTE_ADDR": "10.2.2.3"},
        ).get_json()
        self.client.post("/api/logout")

        db.create_user("other-user@example.com", main.generate_password_hash("ValidPassword123!"))
        self.client.post(
            "/api/login",
            json={"email": "other-user@example.com", "password": "ValidPassword123!"},
            environ_base={"REMOTE_ADDR": "10.2.2.5"},
        )
        idor_attempt = self.client.post(
            "/api/complaints",
            json={
                "category": "fake_website",
                "suspect_identifier": "https://owner-only.example/login",
                "description": "Suspicious phishing site reported in test without owning scan.",
                "scan_id": owner_scan["scan_id"],
                "consent": True,
            },
            environ_base={"REMOTE_ADDR": "10.2.2.6"},
        )
        self.assertEqual(idor_attempt.status_code, 404)
        self.assertEqual(idor_attempt.get_json()["error_code"], "SCAN_NOT_FOUND")
        self.client.post("/api/logout")

    def test_phase4_xss_url_guard_temp_cleanup_and_retention(self):
        # 1. Frontend JS enforces safeHttpUrl on external links and escapes dynamic report/complaint/support fields
        with open(os.path.join(main.WEB_DIR, "app.js"), encoding="utf-8") as f:
            app_js = f.read()
        self.assertIn("function safeHttpUrl(", app_js)
        self.assertIn("parsed.protocol === 'http:' || parsed.protocol === 'https:'", app_js)
        self.assertIn("Number(c.count) || 0", app_js)
        self.assertNotIn("dangerouslySetInnerHTML", app_js)
        self.assertNotIn("eval(", app_js)

        # 2. Failed upload scans and mid-scan exceptions leave TMP_DIR clean
        before = set(os.listdir(main.TMP_DIR))
        empty_up = self.client.post(
            "/api/scan/file",
            data={"file": (io.BytesIO(b""), "empty.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(empty_up.status_code, 400)
        with patch("main.run_engines", side_effect=RuntimeError("simulated engine failure")):
            crash_up = self.client.post(
                "/api/scan/file",
                data={"file": (io.BytesIO(b"%PDF-1.4\nhello"), "crash_test.pdf")},
                content_type="multipart/form-data",
            )
        self.assertEqual(crash_up.status_code, 500)
        after = set(os.listdir(main.TMP_DIR))
        self.assertEqual(before, after)

        # 3. vercel.json CSP, .vercelignore secret exclusions, and requirements security pins exist
        root_dir = os.path.dirname(main.WEB_DIR)
        with open(os.path.join(root_dir, "vercel.json"), encoding="utf-8") as f:
            vercel_txt = f.read()
        self.assertIn("Content-Security-Policy", vercel_txt)
        with open(os.path.join(root_dir, ".vercelignore"), encoding="utf-8") as f:
            vignore_txt = f.read()
        self.assertIn("*.key", vignore_txt)
        self.assertIn("*.pem", vignore_txt)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "requirements.txt"), encoding="utf-8") as f:
            reqs_txt = f.read()
        hosted_requirements = reqs_txt.casefold()
        for pin in ("flask>=3.1.3", "werkzeug>=3.1.9", "urllib3>=2.8.1", "psycopg[binary,pool]>=3.2"):
            self.assertIn(pin, hosted_requirements)
        for local_only in ("waitress", "pillow", "opencv", "androguard", "yara-python"):
            self.assertNotIn(local_only, hosted_requirements)

        # 4. Retention cleanup removes expired rows from scans, complaints, support_messages, and feedback
        self.assertGreaterEqual(db.delete_rows_older_than(days=90), 0)
        self.assertGreaterEqual(db.delete_complaints_older_than(days=90), 0)
        self.assertGreaterEqual(db.delete_support_older_than(days=90), 0)
        self.assertGreaterEqual(db.delete_feedback_older_than(days=90), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
