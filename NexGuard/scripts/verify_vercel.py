"""Check a protected Vercel preview using synthetic, non-consented inputs only.

Requires the authenticated Vercel CLI. Does not send email, submit to external
reputation services, or use real user data.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit


def deployment_url(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname
            or not parsed.hostname.endswith(".vercel.app") or parsed.username
            or parsed.password or parsed.port or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise argparse.ArgumentTypeError("Use an HTTPS vercel.app deployment URL.")
    return value.rstrip("/")


def request(cli, deployment, path, *, payload=None, content_type="application/json"):
    args = [cli, "curl", path, "--deployment", deployment, "--", "--silent",
            "--show-error", "--write-out", "__NEXGUARD_STATUS__%{http_code}"]
    if payload is not None:
        args += ["--request", "POST", "--header", "Content-Type: " + content_type,
                 "--data-binary", "@" + str(payload)]
    completed = subprocess.run(args, capture_output=True, timeout=100, check=False)
    if completed.returncode:
        raise RuntimeError("Vercel CLI request failed")
    body, marker, status = completed.stdout.rpartition(b"__NEXGUARD_STATUS__")
    if not marker or not status.strip().isdigit():
        raise RuntimeError("Vercel CLI did not return an HTTP status")
    return int(status.strip()), body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deployment", type=deployment_url)
    parser.add_argument("--check-size", action="store_true", help="Send a synthetic 4,000,001-byte body")
    args = parser.parse_args()
    cli = shutil.which("vercel")
    if not cli:
        print("Vercel CLI not found.")
        return 2
    checks = []

    def check(name, passed, detail=""):
        checks.append({"check": name, "status": "pass" if passed else "fail", "detail": detail})

    def get_json(path, payload=None, content_type="application/json"):
        status, body = request(cli, args.deployment, path, payload=payload, content_type=content_type)
        return status, json.loads(body)

    try:
        status, html = request(cli, args.deployment, "/")
        check("frontend", status == 200 and b"<html" in html.lower(), str(status))
        status, health = get_json("/api/health")
        caps = health.get("capabilities") or {}
        check("health", status == 200 and health.get("status") == "ok")
        check("hosted runtime", caps.get("hostedRuntime") is True)
        url_sources = (health.get("details") or {}).get("url_sources") or {}
        check("hosted local threat feed", url_sources.get("blocklist") is True
              and (url_sources.get("blocklist_count") or 0) > 0,
              str(url_sources.get("blocklist_count", 0)))
        check("durable persistence", caps.get("persistence") == "postgres", str(caps.get("persistence")))
        check("accounts", caps.get("accounts") is True)
        check("email configured", (health.get("mail") or {}).get("configured") is True)
        providers = caps.get("externalProviders") or {}
        check("MetaDefender configured", (providers.get("metadefender") or {}).get("configured") is True)
        check("binary scanning enabled", caps.get("fileScan") is True and caps.get("maxUploadMb") == 4)
        check("browser QR capability", caps.get("qrScan") is True and caps.get("qrImageUpload") is False)
        with tempfile.TemporaryDirectory(prefix="nexguard-preview-check-") as directory:
            path = Path(directory) / "request.json"
            path.write_text(json.dumps({"url": "https://example.invalid/login",
                                        "allow_external_lookups": False}), encoding="utf-8")
            status, result = get_json("/api/scan/url", path)
            external = result.get("external_lookups") or {}
            results = external.get("provider_results") or []
            check("local URL analysis", status == 200 and result.get("target_type") == "URL")
            check("external consent statuses", status == 200 and external.get("consented") is False
                  and all(r.get("status") == "skipped_no_consent" and r.get("data_sent") == "none" for r in results)
                  and bool(results))
            path.write_text(json.dumps({"content": "https://example.invalid/login", "source": "browser_image",
                                        "allow_external_lookups": False}), encoding="utf-8")
            status, qr = get_json("/api/scan/qr", path)
            check("decoded QR analysis", status == 200 and qr.get("target_type") == "QR")
            if args.check_size:
                path.write_bytes(bytes(4_000_001))
                status, oversized = get_json("/api/scan/file", path, "application/octet-stream")
                check("oversized upload rejected", status == 413 and oversized.get("error_code") == "FILE_TOO_LARGE")
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        check("verification request", False, type(exc).__name__)
    print(json.dumps(checks, indent=2))
    return 0 if all(item["status"] == "pass" for item in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
