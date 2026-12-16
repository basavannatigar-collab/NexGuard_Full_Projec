"""Extra self-test: python test_extra.py  (fake ClamAV server, blocklist, brand checks, stale-cache rules)"""
import io, os, socket, struct, tempfile, threading
from contextlib import redirect_stdout
from io import StringIO
tmp = tempfile.mkdtemp()
os.environ["NEXGUARD_DB"] = os.path.join(tmp, "t.db")
os.environ["NEXGUARD_BLOCKLIST"] = os.path.join(tmp, "blocklist.txt")
port_probe = socket.socket()
port_probe.bind(("127.0.0.1", 0))
clamd_port = port_probe.getsockname()[1]
port_probe.close()
os.environ["CLAMD_PORT"] = str(clamd_port)
os.environ["CLAMSCAN_PATH"] = os.path.join(tmp, "nonexistent.exe")
ok = True
def check(label, cond, extra=""):
    global ok; ok &= bool(cond); print(("PASS" if cond else "FAIL"), "-", label, extra)

# ---- tiny fake clamd (speaks the real protocol: PING, SCAN, INSTREAM) ----
MODE = {"reply": "OK"}
def serve():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", clamd_port)); srv.listen(5)
    while True:
        c, _ = srv.accept()
        buf = b""
        while not buf.endswith(b"\0") and not buf.startswith(b"zINSTREAM"):
            d = c.recv(4096)
            if not d: break
            buf += d
        if buf.startswith(b"zPING"): c.sendall(b"PONG\0")
        elif buf.startswith(b"zSCAN"): c.sendall((b"x: " + MODE["reply"].encode() + b"\0"))
        elif buf.startswith(b"zINSTREAM"):
            rest = buf[len(b"zINSTREAM\0"):]
            while True:
                while len(rest) < 4: rest += c.recv(4096)
                n = struct.unpack("!I", rest[:4])[0]; rest = rest[4:]
                if n == 0: break
                while len(rest) < n: rest += c.recv(65536)
                rest = rest[n:]
            c.sendall(b"stream: " + MODE["reply"].encode() + b"\0")
        c.close()
threading.Thread(target=serve, daemon=True).start()
import time; time.sleep(0.3)

import main
from analyzers import clam_scan, url_analyzer
c = main.app.test_client()
def up(data, name, route="/api/scan/file"):
    return c.post(route, data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data").json

# ---- upload hardening ----
def upload_response(data, name, route="/api/scan/file"):
    return c.post(route, data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")
def no_temp_path(response):
    body = response.get_data(as_text=True).lower()
    return "uploads_tmp" not in body and main.TMP_DIR.lower() not in body
for bad_name in ("...", "   ", " . . "):
    response = upload_response(b"nonempty", bad_name)
    check(f"reject unusable filename {bad_name!r} without path leak", response.status_code == 400 and no_temp_path(response))
response = upload_response(b"", "empty.txt")
check("reject zero-byte upload without path leak", response.status_code == 400 and no_temp_path(response))
previous_max_mb = main.MAX_MB
try:
    main.MAX_MB = 0
    response = upload_response(b"on disk", "oversize.txt")
    check("reject file over disk size limit without path leak", response.status_code == 413 and no_temp_path(response))
finally:
    main.MAX_MB = previous_max_mb
# Exercise these validation responses through the APK route as well.
response = upload_response(b"", "empty.apk", "/api/scan/apk")
check("APK upload rejects zero bytes without path leak", response.status_code == 400 and no_temp_path(response))
response = upload_response(b"x", "...", "/api/scan/apk")
check("APK upload rejects unusable filename without path leak", response.status_code == 400 and no_temp_path(response))


clam_status = clam_scan.status()
check("clamd detected", clam_status["mode"] == "clamd")
r = up(b"hello clean text 1", "a.txt"); check("clean via clamd -> no_detection LOW", r["status"] == "no_detection" and r["risk_level"] == "LOW", r["status"])
MODE["reply"] = "Eicar-Test-Signature FOUND"
r = up(b"pretend virus 2", "b.txt"); check("threat via clamd -> threat_detected", r["status"] == "threat_detected" and r["risk_level"] in ("HIGH", "CRITICAL"), r["risk_level"])
check("signature shown, temp path hidden", "Eicar-Test-Signature" in r["indicators"][0]["evidence"] and "uploads_tmp" not in r["indicators"][0]["evidence"])
MODE["reply"] = "COMPILE ERROR: database missing ERROR"
r = up(b"engine broken 3", "c.txt"); check("ClamAV ERROR is NOT reported as clean", r["status"] in ("scan_error", "inconclusive"), r["status"])
check("scanner errors do not return paths or traces", not any(x in str(r.get("note", "")) for x in ("uploads_tmp", "Traceback", "C:\\Users\\")))
MODE["reply"] = "OK"
r = up(b"engine broken 3", "c.txt"); check("old error result is re-scanned, not reused", r["status"] == "no_detection" and not r["already_scanned"], r["status"])
r2 = up(b"engine broken 3", "c.txt"); check("fresh good result IS reused", r2["already_scanned"] and r2["scan_id"] == r["scan_id"])
a = up(b"PK\x03\x04 same bytes", "x.apk", "/api/scan/apk"); f = up(b"PK\x03\x04 same bytes", "x.apk")
check("same bytes as APK vs FILE are separate scans", a["scan_id"] != f["scan_id"])

# ---- URL layer ----
def u(url): return c.post("/api/scan/url", json={"url": url})
r = u("hyperlinkcreator.com").json
check("no blocklist -> inconclusive (honest), scheme added", r["status"] == "inconclusive", r["status"])
refresh_url = "http://new-threat-feed.example/path"
first = u(refresh_url).json
check("missing blocklist scan is inconclusive", first["status"] == "inconclusive" and not first["already_scanned"], first["status"])
time.sleep(1.1)  # Ensure the feed mtime is newer even on filesystems with one-second timestamp precision.
open(os.environ["NEXGUARD_BLOCKLIST"], "w").write("# t\nhttp://evil-site.example/payload.exe\nbadhost.example\n" + refresh_url + "\n")
updated = u(refresh_url).json
check("new blocklist immediately rechecks prior inconclusive URL", updated["status"] == "threat_detected" and not updated["already_scanned"], updated["status"])
r = u("hyperlinkcreator.com").json
check("blocklist loaded -> inconclusive link is re-checked, now clean", r["status"] == "no_detection" and r["risk_level"] == "LOW", r["status"])
r = u("http://evil-site.example/payload.exe").json
check("exact blocklisted URL -> CRITICAL", r["status"] == "threat_detected" and r["risk_level"] == "CRITICAL")
r = u("https://sub.badhost.example/anything").json
check("subdomain of listed host not wrongly flagged (exact host only)", r["status"] != "threat_detected")
r = u("https://badhost.example/x").json
check("listed host -> CRITICAL", r["risk_level"] == "CRITICAL")
def titles(url): return [i["title"] for i in url_analyzer.analyze_url(url)["indicators"]]
check("paypa1-login.com flagged as imitation", any("Paypal" in t for t in titles("https://paypa1-login.com/signin")), titles("https://paypa1-login.com/signin"))
check("real paypal.com NOT flagged", not titles("https://www.paypal.com/signin"), titles("https://www.paypal.com/signin"))
check("accounts.google.com NOT flagged", not titles("https://accounts.google.com/"), titles("https://accounts.google.com/"))
check("freecodecamp.org NOT flagged (old 'free' bug)", not titles("https://www.freecodecamp.org/learn"), titles("https://www.freecodecamp.org/learn"))
check("HTTPS .online alone does not trigger risky TLD", not titles("https://wikipedia.online/"), titles("https://wikipedia.online/"))
for sample in ("https://earn-money-fast.online/", "https://quickloan-approval.xyz/", "https://sbi-customer-care-num.website/"):
    check(f"scam keyword domain flagged: {sample}", bool(titles(sample)), titles(sample))
for sample, category in (("https://earn-money-fast.online/", "Job Scam"),
                         ("https://quickloan-approval.xyz/", "Loan Fraud"),
                         ("https://sbi-customer-care-num.website/", "Fake Support")):
    findings = url_analyzer.analyze_url(sample)["indicators"]
    category_hits = [i for i in findings if category in i["title"]]
    check(f"one medium suspicious_url indicator for {category}", len(category_hits) == 1 and category_hits[0]["severity"] == "medium" and category_hits[0]["type"] == "suspicious_url")
check("first subdomain keyword is checked", any("Job Scam" in t for t in titles("https://earn.normal-example.com/")))
check("path-only scam keyword is ignored", not any("Job Scam" in t for t in titles("https://normal-example.com/earn-money-fast")))
for sample in ("https://freelancer.com/", "https://shopify.com/", "https://zero-commitment-example.com/"):
    check(f"ordinary domain stays clean: {sample}", not titles(sample), titles(sample))
many = url_analyzer.analyze_url("http://earn-money-fast-login.xyz/verify?redirect=https://other.example")
check("URL shape findings stay capped at four", len(many["indicators"]) <= 4, len(many["indicators"]))
check("sbi.co.in NOT flagged", not titles("https://www.sbi.co.in/"), titles("https://www.sbi.co.in/"))
check("bad port -> 400 not crash", u("http://x.com:99999/").status_code == 400)
check("empty -> 400", u("").status_code == 400)
health = c.get("/api/health").json
check("health has details", "details" in health)
check("health reports blocklist count and age", all(k in health["details"]["url_sources"] for k in ("blocklist_count", "blocklist_age_days")))
blocklist_path = os.environ["NEXGUARD_BLOCKLIST"]
blocklist_text = open(blocklist_path, encoding="utf-8").read()
stale_time = time.time() - 8 * 86400
os.utime(blocklist_path, (stale_time, stale_time))
warning = StringIO()
with redirect_stdout(warning): main.warn_stale_blocklist()
check("stale blocklist prints update warning", "Threat list is stale/missing - run feeds/update_feeds.py" in warning.getvalue())
os.remove(blocklist_path)
warning = StringIO()
with redirect_stdout(warning): main.warn_stale_blocklist()
check("missing blocklist warns without crashing", "Threat list is stale/missing - run feeds/update_feeds.py" in warning.getvalue())
open(blocklist_path, "w", encoding="utf-8").write(blocklist_text)
check("temp folder empty", not os.listdir(main.TMP_DIR))
print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
