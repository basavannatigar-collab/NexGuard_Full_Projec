"""Self-test: python test_backend.py   (uses a temporary database, nothing is left behind)"""
import glob, io, os, tempfile
test_tmp = tempfile.mkdtemp()
os.environ["NEXGUARD_DB"] = os.path.join(test_tmp, "t.db")
os.environ["NEXGUARD_BLOCKLIST"] = os.path.join(test_tmp, "blocklist.txt")
os.environ["DEBUG"] = "1"
os.environ.pop("SMTP_USER", None)
os.environ.pop("SMTP_APP", None)
open(os.environ["NEXGUARD_BLOCKLIST"], "w").close()
import main, db
c = main.app.test_client()
ok = True
def check(label, cond, extra=""):
    global ok
    ok &= bool(cond); print(("PASS" if cond else "FAIL"), "-", label, extra)

health_response = c.get("/api/health")
check("health", health_response.json["status"] == "ok")
check("health does not expose local paths", "clamscan_path" not in health_response.json["details"] and "Traceback" not in health_response.get_data(as_text=True))
support_data = {"name": "Test User", "email": "test@example.com", "topic": "Other",
                "message": "Please help with this test request."}
support_response = c.post("/api/support", json=support_data)
check("support message is stored", support_response.status_code == 201 and support_response.json["message_id"])
check("support message validates email", c.post("/api/support", json={**support_data, "email": "invalid"}).status_code == 400)
def up(name, route="/api/scan/file"):
    return c.post(route, data={"file": (open(f"test_files/{name}", "rb"), name)}, content_type="multipart/form-data")
r = up("03_disguised_report.pdf").json
guest_scan_id = r["scan_id"]
check("disguised pdf -> flagged, not LOW", r["risk_level"] in ("MEDIUM", "HIGH") and r["indicators"], r["risk_level"])
r2 = up("03_disguised_report.pdf").json
check("same file again -> already_scanned, same scan_id", r2["already_scanned"] and r2["scan_id"] == r["scan_id"])
r = up("01_normal_document.pdf").json
check("normal pdf -> inconclusive (no engine yet) or no_detection", r["status"] in ("inconclusive", "no_detection"), r["status"])
r = c.post("/api/scan/file", data={"file": (io.BytesIO(b"MZ different bytes 123"), "invoice.pdf.exe")}, content_type="multipart/form-data").json
check("double extension found", any(i["title"] == "Double extension" for i in r["indicators"]))
check("unsupported type -> 400", up("10_unsupported.xyz").status_code == 400)
check("txt on APK route -> 400", up("11_plain_text.txt", "/api/scan/apk").status_code == 400)
check("apk accepted", up("09_sample.apk", "/api/scan/apk").status_code == 200)
r = c.post("/api/scan/url", json={"url": "http://192.168.1.5/login"}).json
check("url flagged", r["indicators"] and r["target_type"] == "URL", r["risk_level"])
check("url again -> already_scanned", c.post("/api/scan/url", json={"url": "http://192.168.1.5/login/"}).json["already_scanned"])
def scan_row_count():
    connection = db._conn()
    try:
        return connection.execute("SELECT COUNT(*) FROM scans WHERE target_type = ?", ("URL",)).fetchone()[0]
    finally:
        connection.close()
url_rows_before_bad_inputs = scan_row_count()
bad_urls = ("https://(https://remorseful-llama.net/)", "https://a b.com", "https://-bad.com", "https://bad..com")
for bad_url in bad_urls:
    response = c.post("/api/scan/url", json={"url": bad_url})
    check(f"malformed URL rejected without cache: {bad_url}", response.status_code == 400 and "one complete website address" in response.json["error"])
check("malformed URLs create no scan history rows", scan_row_count() == url_rows_before_bad_inputs)
check("valid URL path still scans", c.post("/api/scan/url", json={"url": "https://example.com/path"}).status_code == 200)
check("raw IPv4 URL still scans", c.post("/api/scan/url", json={"url": "http://192.168.1.5/login"}).status_code == 200)
check("bad url -> 400", c.post("/api/scan/url", json={"url": "ftp://x.com"}).status_code == 400)
check("no body -> 400", c.post("/api/scan/url", data="not json").status_code == 400)
check("guest has no saved history", c.get("/api/scans").json["scans"] == [])
guest_delete = c.delete("/api/scans")
check("guest delete asks user to log in", guest_delete.status_code == 401 and "log in to keep history" in guest_delete.json["error"].lower())
check("guest cannot fetch scan detail", c.get(f"/api/scans/{guest_scan_id}").status_code == 404)

email = "private-history@example.com"
password = "safe-pass-123"
registered = c.post("/api/register", json={"email": email, "password": password})
check("register account", registered.status_code == 201)
check("password is stored as a hash", db.get_user(email)["password_hash"] != password)
check("duplicate email is friendly", c.post("/api/register", json={"email": email, "password": password}).status_code == 409)
check("login succeeds", c.post("/api/login", json={"email": email, "password": password}).status_code == 200)
check("me returns signed-in user", c.get("/api/me").json["user"]["email"] == email)
private_scan = c.post("/api/scan/url", json={"url": "http://private-history.example/account-scan"}).json
private_history = c.get("/api/scans").json["scans"]
check("logged-in scan appears in own history", any(item["scan_id"] == private_scan["scan_id"] for item in private_history))
check("logged-in user can fetch own scan", c.get(f"/api/scans/{private_scan['scan_id']}").status_code == 200)
c.post("/api/logout")
check("logout clears session", c.get("/api/me").json["user"] is None)
check("logout hides prior history", c.get("/api/scans").json["scans"] == [])
second_email = "another-user@example.com"
second_user_ip = {"REMOTE_ADDR": "198.51.100.73"}
c.post("/api/register", json={"email": second_email, "password": password}, environ_base=second_user_ip)
c.post("/api/login", json={"email": second_email, "password": password}, environ_base=second_user_ip)
check("another user cannot see first user's history", c.get("/api/scans").json["scans"] == [])
check("another user cannot fetch first user's scan", c.get(f"/api/scans/{private_scan['scan_id']}").status_code == 404)
other_scan = c.post("/api/scan/url", json={"url": "http://another-history.example/user-two"}).json
check("second user has a private scan", any(item["scan_id"] == other_scan["scan_id"] for item in c.get("/api/scans").json["scans"]))
c.post("/api/logout")
c.post("/api/login", json={"email": email, "password": password})
check("delete history succeeds", c.delete("/api/scans").status_code == 200)
check("delete empties current user's history", c.get("/api/scans").json["scans"] == [])
c.post("/api/logout")
c.post("/api/login", json={"email": second_email, "password": password})
check("delete leaves other user's history untouched", any(item["scan_id"] == other_scan["scan_id"] for item in c.get("/api/scans").json["scans"]))
c.post("/api/logout")

reset_email = "password-reset@example.com"
reset_old_password = "old-safe-pass-123"
reset_new_password = "new-safe-pass-456"
db.create_user(reset_email, main.generate_password_hash(reset_old_password))
reset_client = main.app.test_client()
def reset_post(path, payload, ip):
    return reset_client.post(path, json=payload, environ_base={"REMOTE_ADDR": ip})

unknown_reset = reset_post("/api/forgot-password", {"email": "not-registered@example.com"}, "198.51.100.80")
known_reset = reset_post("/api/forgot-password", {"email": reset_email}, "198.51.100.81")
check("forgot password has the same generic reply for unknown email", unknown_reset.status_code == 200 and known_reset.status_code == 200 and unknown_reset.json["message"] == known_reset.json["message"] == main.RESET_MESSAGE)
otp = known_reset.json.get("dev_otp", "")
reset_user = db.get_user(reset_email)
reset_connection = db._conn()
try:
    stored_otp = reset_connection.execute("SELECT otp_hash FROM password_resets WHERE user_id = ? ORDER BY id DESC LIMIT 1", (reset_user["id"],)).fetchone()[0]
finally:
    reset_connection.close()
check("reset code is stored as a SHA-256 hash", len(stored_otp) == 64 and stored_otp != otp)
wrong_code = reset_post("/api/verify-reset-code", {"email": reset_email, "otp": "000000" if otp != "000000" else "000001"}, "198.51.100.82")
check("wrong reset code is rejected", wrong_code.status_code == 400 and wrong_code.json["error"] == main.RESET_CODE_ERROR)
verified_code = reset_post("/api/verify-reset-code", {"email": reset_email, "otp": otp}, "198.51.100.83")
check("correct reset code verifies", verified_code.status_code == 200)
reset_client.post("/api/login", json={"email": reset_email, "password": reset_old_password}, environ_base={"REMOTE_ADDR": "198.51.100.84"})
reset_result = reset_post("/api/reset-password", {"email": reset_email, "otp": otp, "new_password": reset_new_password}, "198.51.100.85")
check("correct reset code changes password once", reset_result.status_code == 200)
check("successful password reset clears the session", reset_client.get("/api/me").json["user"] is None)
reuse_result = reset_post("/api/reset-password", {"email": reset_email, "otp": otp, "new_password": "another-safe-pass"}, "198.51.100.86")
check("used reset code is rejected", reuse_result.status_code == 400 and reuse_result.json["error"] == main.RESET_CODE_ERROR)
check("old password no longer works", reset_post("/api/login", {"email": reset_email, "password": reset_old_password}, "198.51.100.87").status_code == 401)
check("new password can log in", reset_post("/api/login", {"email": reset_email, "password": reset_new_password}, "198.51.100.88").status_code == 200)

expired_reset = reset_post("/api/forgot-password", {"email": reset_email}, "198.51.100.89")
expired_row = db._conn()
try:
    expired_row.execute("UPDATE password_resets SET expires_at = ? WHERE id = (SELECT id FROM password_resets WHERE user_id = ? ORDER BY id DESC LIMIT 1)",
                        ("2000-01-01T00:00:00+00:00", reset_user["id"]))
    expired_row.commit()
finally:
    expired_row.close()
expired_verify = reset_post("/api/verify-reset-code", {"email": reset_email, "otp": expired_reset.json["dev_otp"]}, "198.51.100.90")
check("expired reset code is rejected after DB expiry change", expired_verify.status_code == 400 and expired_verify.json["error"] == main.RESET_CODE_ERROR)
third_reset = reset_post("/api/forgot-password", {"email": reset_email}, "198.51.100.91")
check("third reset request in an hour is allowed", third_reset.status_code == 200 and "dev_otp" in third_reset.json)
fourth_reset = reset_post("/api/forgot-password", {"email": reset_email}, "198.51.100.91")
check("fourth reset request in an hour does not issue another code", fourth_reset.status_code == 200 and fourth_reset.json["message"] == main.RESET_MESSAGE and "dev_otp" not in fourth_reset.json)

failed_login = c.post("/api/login", json={"email": "missing@example.com", "password": password},
                      environ_base={"REMOTE_ADDR": "198.51.100.74"})
check("failed login is generic", failed_login.json["error"] == "Wrong email or password")
main.scan_lock.acquire()
blocked_upload = up("02_normal_image.png")
main.scan_lock.release()
check("second file upload is blocked by scan lock", blocked_upload.status_code == 429)

rate_client = main.app.test_client()
rate_ip = {"REMOTE_ADDR": "198.51.100.71"}
for _ in range(main.SCAN_LIMIT_PER_MINUTE):
    rate_client.post("/api/scan/url", json={"url": "ftp://invalid.example"}, environ_base=rate_ip)
blocked = rate_client.post("/api/scan/url", json={"url": "ftp://invalid.example"}, environ_base=rate_ip)
check("scan limiter returns 429 after 30 attempts", blocked.status_code == 429 and "too many scans" in blocked.json["error"].lower())
blocked_again = rate_client.post("/api/scan/url", json={"url": "ftp://invalid.example"}, environ_base=rate_ip)
check("blocked scan attempts are counted", blocked_again.status_code == 429)

login_ip = {"REMOTE_ADDR": "198.51.100.72"}
for _ in range(main.AUTH_LIMIT_PER_MINUTE):
    auth_response = rate_client.post("/api/login", json={"email": "nobody@example.com", "password": "wrong-pass"}, environ_base=login_ip)
blocked_login = rate_client.post("/api/login", json={"email": "nobody@example.com", "password": "wrong-pass"}, environ_base=login_ip)
check("auth limiter returns 429 after 5 attempts", auth_response.status_code == 401 and blocked_login.status_code == 429)
check("temp folder empty", not os.listdir(main.TMP_DIR))
print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
