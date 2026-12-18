r"""Seed NexGuard's local scanner with safe, synthetic history for one account.

This script sends data only to the explicitly allowed loopback backend. It
never opens, resolves, or downloads any submitted URL. External lookups are
always disabled. Credentials are read with getpass, used once for the local
login request, and never written to disk or printed.

Run from Backend with:
    .\venv\Scripts\python.exe .\scripts\seed_scan_history.py

The run is intentionally slow enough to stay under the backend's scan limit.
It creates docs/SCAN_HISTORY_EVIDENCE.md only after it verifies the results
through the signed-in account's own /api/scans endpoint.
"""
from __future__ import annotations

import getpass
import ipaddress
import io
import json
import os
import random
import re
import sys
import tarfile
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
import requests
from PIL import Image


BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
TARGET_EMAIL = "basavannatigar@gmail.com"
DEFAULT_BASE = "http://127.0.0.1:8000"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
PAUSE_BETWEEN_SCANS = 2.35  # 25.5 scan requests/minute, below the 30/minute server limit.
URL_FEED = BACKEND_DIR / "feeds" / "blocklist.txt"
APK_SAMPLE = BACKEND_DIR / "test_files" / "09_sample.apk"
EVIDENCE_FILE = REPO_DIR / "docs" / "SCAN_HISTORY_EVIDENCE.md"


def require_local_base(raw: str) -> str:
    parts = urlsplit(raw)
    if (parts.scheme != "http" or parts.hostname not in LOCAL_HOSTS or
            parts.username or parts.password or parts.path not in ("", "/") or
            parts.query or parts.fragment):
        raise ValueError("Only the local HTTP backend at 127.0.0.1 or localhost is allowed.")
    return raw.rstrip("/")


def _read_local_feed() -> list[str]:
    if not URL_FEED.is_file():
        return []
    candidates: list[str] = []
    for line in URL_FEED.read_text(encoding="utf-8", errors="replace").splitlines():
        candidate = line.strip()
        try:
            parts = urlsplit(candidate)
            if _valid_scannable_url(candidate, parts):
                candidates.append(candidate)
        except ValueError:
            continue
    return list(dict.fromkeys(candidates))


def _valid_scannable_url(candidate: str, parts=None) -> bool:
    """Mirror the backend's static URL shape checks without resolving hosts."""
    if not candidate or len(candidate) > 2048 or any(ch.isspace() for ch in candidate):
        return False
    if candidate.count("://") > 1 or any(ch in candidate for ch in "()[]{}"):
        return False
    try:
        parts = parts or urlsplit(candidate)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        return False
    if (parts.scheme not in ("http", "https") or not host or parts.username or parts.password
            or "@" in parts.path or "@" in parts.query or "@" in parts.fragment):
        return False
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        labels = host.split(".")
        return (len(host) <= 253 and len(labels) >= 2 and re.fullmatch(r"[A-Za-z]{2,63}", labels[-1])
                and all(1 <= len(label) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                        for label in labels))


def build_url_cases(run_tag: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return 110 accepted URL strings and 10 malformed strings for rejection checks."""
    cases: list[tuple[str, str]] = []
    feed_items = _read_local_feed()
    if len(feed_items) < 20:
        raise RuntimeError("The local threat feed has fewer than 20 valid HTTP(S) entries.")
    # Keep these exact feed URLs intact: changing the path/query can turn a real
    # local-feed match into an unrelated URL. Unique feed entries already give
    # distinct scan inputs; the run tag is used by the other synthetic cases.
    for raw in feed_items[:20]:
        cases.append(("Local feed match", raw))

    for i in range(20):
        cases.append(("Phishing wording", f"https://secure-login-verify-{run_tag}-{i:02d}.invalid/account"))
    for i, label in enumerate(("arnazon", "faceb00k", "micros0ft", "paypa1", "g00gle", "app1e", "paytm", "phonepe", "flipkart", "netfl1x")):
        cases.append(("Lookalike domain", f"https://{label}-support-{run_tag}-{i:02d}.invalid/login"))
    for i, label in enumerate(("xn--pypal-4ve", "xn--80ak6aa92e", "xn--paypa1-login", "xn--micros0ft", "xn--gogle", "xn--faceb00k", "xn--bank-kyc", "xn--secure-update", "xn--wallet-verify", "xn--prize-claim")):
        cases.append(("Punycode / IDN", f"https://{label}-{run_tag}-{i:02d}.invalid/verify"))
    for i in range(5):
        cases.append(("IPv4 literal", f"http://192.0.2.{i + 1}/login?run={run_tag}-{i}"))
    for i, brand in enumerate(("paypal.com", "accounts.google.com", "amazon.com", "microsoft.com", "sbi.co.in")):
        cases.append(("User-info @ authority", f"https://{brand}@evil-{run_tag}-{i:02d}.invalid/login"))
    for i, host in enumerate(("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "buff.ly")):
        cases.append(("Shortener host", f"https://{host}/{run_tag}-{i:02d}"))
    for i in range(10):
        cases.append(("HTTP / unusual port", f"http://secure-login-{run_tag}-{i:02d}.invalid:{8080 + i}/verify"))
    legitimate = (
        "google.com", "github.com", "wikipedia.org", "microsoft.com", "rbi.org.in",
        "mozilla.org", "python.org", "w3.org", "nasa.gov", "cloudflare.com",
        "who.int", "un.org", "india.gov.in", "nic.in", "ubuntu.com",
        "kernel.org", "archive.org", "ietf.org", "mit.edu", "stanford.edu",
    )
    for i, host in enumerate(legitimate):
        cases.append(("Legitimate control", f"https://{host}/nexguard-seed/{run_tag}/{i:02d}"))

    malformed = [
        ("Dangerous scheme", "javascript:alert(1)"),
        ("Dangerous scheme", "data:text/plain,not-a-link"),
        ("Dangerous scheme", "file:///C:/Windows/win.ini"),
        ("Unsupported scheme", "ftp://example.com/file"),
        ("Empty input", ""),
        ("Malformed address", "https://"),
        ("Malformed address", "https://a b.invalid/"),
        ("Malformed address", "https://-bad.invalid/"),
        ("Unsupported numeric host", "http://0x7f000001/"),
        ("Overlong input", "https://" + "a" * 2100 + ".invalid/"),
    ]
    return cases, malformed


def _zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content.encode() if isinstance(content, str) else content)
    return out.getvalue()


def build_safe_files(run_tag: str) -> list[tuple[str, bytes]]:
    """Create varied benign files with distinct bytes so cache dedupe won't collapse them."""
    nonce = f"NexGuard static-analysis sample {run_tag}\n"
    docx = _zip_bytes({
        "[Content_Types].xml": "<?xml version='1.0'?><Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Default Extension='xml' ContentType='application/xml'/><Override PartName='/word/document.xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/></Types>",
        "_rels/.rels": "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='word/document.xml'/></Relationships>",
        "word/document.xml": f"<document xmlns='http://schemas.openxmlformats.org/wordprocessingml/2006/main'><body><p><r><t>{nonce}</t></r></p></body></document>",
    })
    xlsx = _zip_bytes({
        "[Content_Types].xml": "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Default Extension='xml' ContentType='application/xml'/><Override PartName='/xl/workbook.xml' ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'/></Types>",
        "_rels/.rels": "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='xl/workbook.xml'/></Relationships>",
        "xl/workbook.xml": f"<workbook xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'><sheets/><definedNames><definedName name='Seed'>{run_tag}</definedName></definedNames></workbook>",
    })
    pptx = _zip_bytes({
        "[Content_Types].xml": "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Default Extension='xml' ContentType='application/xml'/><Override PartName='/ppt/presentation.xml' ContentType='application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml'/></Types>",
        "_rels/.rels": "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='ppt/presentation.xml'/></Relationships>",
        "ppt/presentation.xml": f"<presentation xmlns='http://schemas.openxmlformats.org/presentationml/2006/main'><sldIdLst/><seed>{run_tag}</seed></presentation>",
    })
    docm = _zip_bytes({
        "[Content_Types].xml": "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/><Default Extension='xml' ContentType='application/xml'/><Override PartName='/word/document.xml' ContentType='application/vnd.ms-word.document.macroEnabled.main+xml'/></Types>",
        "word/document.xml": f"<document xmlns='http://schemas.openxmlformats.org/wordprocessingml/2006/main'><body><p>{run_tag}</p></body></document>",
        "word/vbaProject.bin": b"NEXGUARD-HARMLESS-STATIC-SAMPLE-" + run_tag.encode(),
    })
    pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
           b"2 0 obj<</Type/Pages/Count 0/Kids[]>>endobj\n"
           b"% " + nonce.encode() + b"\ntrailer<</Root 1 0 R>>\n%%EOF\n")
    png_io = io.BytesIO()
    Image.new("RGB", (160, 90), (225, 235, 245)).save(png_io, format="PNG", pnginfo=None)
    png = png_io.getvalue() + nonce.encode()
    zip_sample = _zip_bytes({"readme.txt": nonce, "folder/data.txt": "Harmless archive member.\n"})
    tar_io = io.BytesIO()
    with tarfile.open(fileobj=tar_io, mode="w:gz") as archive:
        data = (nonce + "Safe synthetic archive content\n").encode()
        info = tarfile.TarInfo(f"readme-{run_tag}.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return [
        ("sample.pdf", pdf), ("sample.docx", docx), ("sample.xlsx", xlsx),
        ("sample.pptx", pptx), ("sample.txt", nonce.encode()),
        ("sample.csv", f"id,note\n{run_tag},safe synthetic sample\n".encode()),
        ("sample.png", png), ("sample.zip", zip_sample),
        ("sample.tar.gz", tar_io.getvalue()), (f"invoice-{run_tag}.pdf.exe", b"MZ" + nonce.encode()),
        ("sample.docm", docm),
    ]


def build_qr_images(run_tag: str, folder: Path) -> list[tuple[str, Path]]:
    payloads = [
        ("URL", f"https://example.com/nexguard/{run_tag}"),
        ("Phishing-style URL", f"https://secure-login-verify-{run_tag}.invalid/account"),
        ("Plain text", f"NexGuard safe QR text sample {run_tag}"),
        ("vCard", f"BEGIN:VCARD\nVERSION:3.0\nFN:NexGuard Sample {run_tag}\nEND:VCARD"),
        ("Wi-Fi", f"WIFI:T:WPA;S:NexGuardSample-{run_tag};P:synthetic-only;;"),
        ("UPI-like string", f"upi://pay?pa=sample-{run_tag}@upi&pn=NexGuard"),
        ("Email", f"mailto:sample-{run_tag}@example.invalid"),
        ("Phone", f"tel:+91000000{random.randint(1000, 9999)}"),
        ("SMS", f"SMSTO:+910000000000:Safe NexGuard sample {run_tag}"),
        ("Unrecognized payload", f"NEXGUARD-UNKNOWN-{run_tag}-not-a-link"),
    ]
    files = []
    for index, (category, payload) in enumerate(payloads, 1):
        path = folder / f"qr-{index:02d}.png"
        qrcode.make(payload).save(path)
        files.append((category, path))
    return files


def request_with_retry(session: requests.Session, method: str, url: str, **kwargs) -> requests.Response:
    for attempt in range(3):
        response = session.request(method, url, timeout=30, **kwargs)
        if response.status_code != 429:
            return response
        if attempt == 2:
            raise RuntimeError("Local scan endpoint remained rate-limited after two waits.")
        print("Rate limit reached; waiting 65 seconds before retrying.")
        time.sleep(65)
    raise RuntimeError("Unreachable retry state")


def list_all_scans(session: requests.Session, base: str) -> list[dict]:
    scans: list[dict] = []
    offset = 0
    while True:
        response = session.get(f"{base}/api/scans", params={"limit": 100, "offset": offset}, timeout=20)
        response.raise_for_status()
        data = response.json()
        page = data.get("scans", [])
        scans.extend(page)
        if not data.get("has_more"):
            return scans
        offset += len(page)


def write_evidence(run_tag: str, account_email: str, category_ids: dict[str, list[str]], history: list[dict], rejected: int, apk_result: dict | None) -> None:
    EVIDENCE_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# NexGuard Scan History Evidence", "",
        f"- Account: `{account_email}`", f"- Captured (UTC): `{datetime.now(timezone.utc).isoformat(timespec='seconds')}`",
        f"- Run tag: `{run_tag}`", "- Scanner: authenticated local Flask API; URLs were submitted only as text and never opened/resolved.",
        "- External URL/hash lookups: disabled for every submitted scan.", "",
        "## Results", "", "| Category | Submitted / verified | Sample scan IDs |", "|---|---:|---|",
    ]
    for category, scan_ids in category_ids.items():
        lines.append(f"| {category} | {len(scan_ids)} | {', '.join(f'`{sid}`' for sid in scan_ids[:3]) or '—'} |")
    lines.extend([
        f"| Malformed URL rejection checks (not stored as scans) | {rejected} rejected | — |",
        f"| Total account history entries after run | {len(history)} | — |", "",
        "Every URL scan response was checked for local-only consent. The account history was fetched through the authenticated API after scanning. This evidence describes scanner requests and saved records; a no-detection result is not proof of safety.",
    ])
    if apk_result:
        lines.extend(["", "## APK analyzer result", "", f"- Scan ID: `{apk_result.get('scan_id', 'unavailable')}`",
                      f"- Status / risk: `{apk_result.get('status', 'unknown')}` / `{apk_result.get('risk_level', 'unknown')}`",
                      f"- Analyzer notes: `{'; '.join(str(x) for x in apk_result.get('errors', [])[:3]) or 'No analyzer error reported.'}`"])
    EVIDENCE_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    base = require_local_base(os.environ.get("NEXGUARD_LOCAL_URL", DEFAULT_BASE))
    print("NexGuard scan-history seeder: local scanner only; external lookups stay off.")
    email = input("Account email or username: ").strip()
    password = getpass.getpass("Account password (input is hidden): ")
    if not email or not password:
        print("Email/username and password are required.", file=sys.stderr)
        return 2

    session = requests.Session()
    session.trust_env = False  # Do not send local requests through configured proxies.
    health = session.get(f"{base}/api/health", timeout=10)
    health.raise_for_status()
    if (health.json().get("authPolicyVersion") != 3 or health.json().get("scanPolicyVersion") != 3
            or not health.json().get("capabilities", {}).get("urlScan")):
        raise RuntimeError("The local backend is not the verified NexGuard version or URL scanning is disabled.")
    login = request_with_retry(session, "POST", f"{base}/api/login", json={"identifier": email, "password": password})
    password = ""  # Drop the reference immediately; requests session only retains its own auth cookie.
    if login.status_code != 200:
        print("Local sign-in failed. Check the account identifier/password in the local app.", file=sys.stderr)
        return 2
    me = session.get(f"{base}/api/me", timeout=10)
    me.raise_for_status()
    account = (me.json().get("user") or {}).get("email", "").strip().lower()
    if account != TARGET_EMAIL:
        session.close()
        raise RuntimeError("The signed-in account is not the requested history owner; no scans were sent.")

    run_tag = uuid.uuid4().hex[:12]
    urls, malformed = build_url_cases(run_tag)
    files = build_safe_files(run_tag)
    category_ids: dict[str, list[str]] = {}
    submitted_ids: set[str] = set()
    last_scan_at = 0.0

    def record(category: str, payload: dict, expected_type: str) -> None:
        scan_id = str(payload.get("scan_id") or "")
        if not scan_id:
            raise RuntimeError(f"{category} response did not include a scan ID.")
        if payload.get("target_type") != expected_type:
            raise RuntimeError(f"{category} returned target type {payload.get('target_type')!r}; expected {expected_type}.")
        if scan_id in submitted_ids:
            raise RuntimeError(f"Duplicate scan ID while creating unique {category} history.")
        submitted_ids.add(scan_id)
        category_ids.setdefault(category, []).append(scan_id)

    def pace():
        nonlocal last_scan_at
        wait = PAUSE_BETWEEN_SCANS - (time.monotonic() - last_scan_at)
        if last_scan_at and wait > 0:
            time.sleep(wait)
        last_scan_at = time.monotonic()

    try:
        print(f"Authenticated as target account. Submitting {len(urls)} URL strings; none will be visited.")
        for category, value in urls:
            pace()
            response = request_with_retry(session, "POST", f"{base}/api/scan/url",
                                          json={"url": value, "allow_external_lookups": False})
            if response.status_code != 200:
                raise RuntimeError(f"URL scan failed ({category}, HTTP {response.status_code}); response: {response.text[:180]}")
            payload = response.json()
            external = payload.get("external_lookups") or {}
            if external.get("consented") is True:
                raise RuntimeError("Backend reported external consent despite explicit false; stopping immediately.")
            record(category, payload, "URL")

        rejected = 0
        for category, value in malformed:
            pace()
            response = request_with_retry(session, "POST", f"{base}/api/scan/url",
                                          json={"url": value, "allow_external_lookups": False})
            if response.status_code != 400:
                raise RuntimeError(f"Malformed URL validation unexpected result: {category} returned HTTP {response.status_code}.")
            rejected += 1

        with tempfile.TemporaryDirectory(prefix="nexguard-safe-scan-seed-") as temp_name:
            temp = Path(temp_name)
            for filename, content in files:
                pace()
                response = request_with_retry(
                    session, "POST", f"{base}/api/scan/file",
                    files={"file": (filename, content, "application/octet-stream")},
                    data={"allow_external_lookups": "false"},
                )
                if response.status_code != 200:
                    raise RuntimeError(f"Safe file scan failed for {filename} (HTTP {response.status_code}).")
                record("Safe synthetic file", response.json(), "FILE")

            for category, qr_path in build_qr_images(run_tag, temp):
                pace()
                with qr_path.open("rb") as handle:
                    response = request_with_retry(
                        session, "POST", f"{base}/api/scan/qr",
                        files={"file": (qr_path.name, handle, "image/png")},
                        data={"allow_external_lookups": "false"},
                    )
                if response.status_code != 200:
                    raise RuntimeError(f"QR scan failed ({category}, HTTP {response.status_code}).")
                payload = response.json()
                external = payload.get("external_lookups") or {}
                if external.get("consented") is True:
                    raise RuntimeError("QR scan reported external consent despite explicit false; stopping immediately.")
                record("QR: " + category, payload, "QR")

        apk_result = None
        if APK_SAMPLE.is_file():
            pace()
            with APK_SAMPLE.open("rb") as handle:
                response = request_with_retry(
                    session, "POST", f"{base}/api/scan/apk",
                    files={"file": ("09_sample.apk", handle, "application/vnd.android.package-archive")},
                    data={"allow_external_lookups": "false"},
                )
            if response.status_code != 200:
                raise RuntimeError(f"APK sample scan failed (HTTP {response.status_code}).")
            apk_result = response.json()
            record("APK sample", apk_result, "APK")
        else:
            print("No existing APK fixture was found; APK scan was skipped.")

        history = list_all_scans(session, base)
        actual_ids = {str(row.get("scan_id")) for row in history}
        if not submitted_ids.issubset(actual_ids):
            raise RuntimeError("History verification did not find every scan ID submitted in this run.")
        url_count = sum(len(ids) for category, ids in category_ids.items() if category in {c for c, _ in urls})
        if url_count < 100:
            raise RuntimeError(f"Only {url_count} unique valid URL scans were recorded; need at least 100.")
        run_rows = [row for row in history if str(row.get("scan_id")) in submitted_ids]
        type_counts: dict[str, int] = {}
        for row in run_rows:
            kind = str(row.get("target_type") or "UNKNOWN")
            type_counts[kind] = type_counts.get(kind, 0) + 1
        required_types = {"URL": 100, "FILE": 10, "QR": 10, "APK": 1}
        for kind, minimum in required_types.items():
            if type_counts.get(kind, 0) < minimum:
                raise RuntimeError(f"History verification found only {type_counts.get(kind, 0)} {kind} entries from this run; need {minimum}.")
        write_evidence(run_tag, account, category_ids, history, rejected, apk_result)
        print(json.dumps({
            "account_verified": account,
            "run_tag": run_tag,
            "unique_urls": url_count,
            "malformed_urls_rejected": rejected,
            "file_scans": len(category_ids.get("Safe synthetic file", [])),
            "qr_scans": sum(len(v) for k, v in category_ids.items() if k.startswith("QR:")),
            "apk_scans": len(category_ids.get("APK sample", [])),
            "verified_history_count": len(history),
            "run_target_type_counts": type_counts,
            "evidence_file": str(EVIDENCE_FILE),
            "external_consent": False,
        }, indent=2))
    finally:
        session.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
