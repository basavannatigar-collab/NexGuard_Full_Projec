"""Consent-gated MetaDefender Cloud v4 file scanning.

The caller must separately obtain permission to share file bytes with OPSWAT.
Only the fixed API origin is contacted. Responses and polling are bounded.
"""
import json
import hashlib
import os
import re
import time
import urllib.error
import urllib.request

from . import result
from .reputation import expires

MAX_FILE_BYTES = 4_000_000
MAX_RESPONSE_BYTES = 256 * 1024
POLL_SECONDS = 12
REQUEST_SECONDS = 4
BASE_URL = "https://api.metadefender.com/v4/file"


def configured():
    return bool(os.environ.get("METADEFENDER_API_KEY", "").strip())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(req, timeout):
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Response too large")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid response")
    return payload


def _poll_request(req, timeout):
    """Retry a read once on a transient failure. Never retry file submission."""
    deadline = time.monotonic() + timeout
    try:
        return _request(req, timeout)
    except urllib.error.HTTPError as exc:
        remaining = deadline - time.monotonic()
        if exc.code not in (429, 500, 502, 503, 504) or remaining < 0.5:
            raise
        time.sleep(0.2)
        return _request(req, max(0.1, deadline - time.monotonic()))


def scan_file_cached(path, sha256, owner, *, consent, store):
    """Bound file submissions with durable budgets and owner-scoped caching."""
    provider = "metadefender"
    if consent is not True:
        return result(provider, "skipped_no_consent", summary="File sharing was not authorized.")
    if not configured():
        return result(provider, "not_configured", summary="MetaDefender is not configured.")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return result(provider, "failed", summary="Invalid file fingerprint.")
    digest = hashlib.sha256((str(owner) + ":" + sha256).encode()).hexdigest()
    cached = store.get_provider_cache(provider, "file_consented", digest)
    if cached:
        return {**cached, "cached": True, "data_sent": "none"}
    if store.get_provider_cache(provider, "circuit", "file"):
        return result(provider, "failed", summary="File scanning is temporarily paused after a provider failure.")
    if store.rate_limit_exceeded("metadefender_file_claim", digest, 1, 30):
        return result(provider, "not_run", summary="An identical file scan is already in progress or was recently attempted.")
    if store.rate_limit_exceeded("metadefender_minute", "global", 3, 60):
        return result(provider, "rate_limited", summary="NexGuard's minute file-scan budget is exhausted.")
    if store.rate_limit_exceeded("metadefender_day", "global", 50, 86400):
        return result(provider, "quota_exhausted", summary="NexGuard's daily file-scan budget is exhausted.")
    answer = scan_file(path, consent=True)
    if answer["status"] == "ok":
        store.put_provider_cache(provider, "file_consented", digest, answer, expires(1800))
    elif answer["status"] in ("failed", "timed_out", "rate_limited"):
        store.put_provider_cache(provider, "circuit", "file", {"paused": True}, expires(30))
    return answer


def scan_file(path, *, consent=False):
    """Submit at most 4 MB after explicit file-sharing consent. Never execute it."""
    provider = "metadefender"
    if consent is not True:
        return result(provider, "skipped_no_consent", summary="File sharing was not authorized.")
    key = os.environ.get("METADEFENDER_API_KEY", "").strip()
    if not key:
        return result(provider, "not_configured", summary="MetaDefender is not configured.")
    try:
        size = os.path.getsize(path)
        if not 0 < size <= MAX_FILE_BYTES:
            return result(provider, "not_run", summary="File exceeds the 4 MB limit or is empty.")
        with open(path, "rb") as source:
            content = source.read(MAX_FILE_BYTES + 1)
        if len(content) != size or len(content) > MAX_FILE_BYTES:
            return result(provider, "failed", summary="File changed during preparation.")
    except OSError:
        return result(provider, "failed", summary="File could not be read.")

    start = time.monotonic()
    sent = "file"
    headers = {"apikey": key, "Content-Type": "application/octet-stream", "Accept": "application/json"}
    try:
        upload = _request(urllib.request.Request(BASE_URL, data=content, headers=headers, method="POST"), REQUEST_SECONDS)
        data_id = upload.get("data_id", "")
        if not isinstance(data_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,160}", data_id):
            raise ValueError("Invalid scan identifier")
        deadline = start + POLL_SECONDS
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            req = urllib.request.Request(BASE_URL + "/" + data_id, headers={"apikey": key, "Accept": "application/json"})
            report = _poll_request(req, min(REQUEST_SECONDS, max(0.1, remaining)))
            scan = report.get("scan_results") or {}
            if not isinstance(scan, dict):
                raise ValueError("Invalid scan result")
            if scan.get("progress_percentage") == 100:
                count, total = scan.get("total_detected_avs"), scan.get("total_avs")
                code = scan.get("scan_all_result_i")
                if not isinstance(count, int) or not isinstance(total, int) or not 0 <= count <= total or total < 1:
                    raise ValueError("Incomplete engine counts")
                if code == 3:
                    return result(provider, "failed", summary="Provider did not complete a usable scan.", data_sent=sent)
                if code == 2:
                    verdict = "context"
                elif count > 0 or code == 1:
                    verdict = "match"
                elif code == 0:
                    verdict = "no_match"
                else:
                    return result(provider, "failed", summary="Provider did not complete a usable scan.", data_sent=sent)
                return result(provider, "ok", verdict=verdict,
                              summary="MetaDefender reported a threat." if verdict == "match" else "MetaDefender reported a suspicious result." if verdict == "context" else "MetaDefender reported no detection.",
                              details={"detected_engines": count, "total_engines": total},
                              latency_ms=int((time.monotonic() - start) * 1000), data_sent=sent)
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        return result(provider, "timed_out", summary="Provider scan did not finish within the time limit.", data_sent=sent)
    except urllib.error.HTTPError as exc:
        status = "rate_limited" if exc.code == 429 else "failed"
        return result(provider, status, summary="Provider request was rejected or failed.", data_sent=sent)
    except (TimeoutError, urllib.error.URLError) as exc:
        timeout = isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)
        return result(provider, "timed_out" if timeout else "failed", summary="Provider request did not complete.", data_sent=sent)
    except (ValueError, TypeError, OSError):
        return result(provider, "failed", summary="Provider returned an unusable response.", data_sent=sent)
