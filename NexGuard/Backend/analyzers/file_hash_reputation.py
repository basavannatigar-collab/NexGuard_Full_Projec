"""Optional, consent-gated SHA-256 reputation lookups. Never uploads file bytes."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .providers import result as provider_result
from .providers import guard

TIMEOUT_SECONDS = 4
MAX_RESPONSE_BYTES = 256 * 1024


def malwarebazaar_key():
    return (os.environ.get("MALWAREBAZAAR_AUTH_KEY") or os.environ.get("ABUSECH_AUTH_KEY") or "").strip()


def configured():
    return {"circl_hashlookup": True, "malwarebazaar": bool(malwarebazaar_key())}


def _read_json(req):
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Provider response exceeded the size limit")
    return json.loads(raw.decode("utf-8"))


def _circl(hash_value):
    url = "https://hashlookup.circl.lu/lookup/sha256/" + urllib.parse.quote(hash_value, safe="")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "NexGuard/1.0"})
    try:
        payload = _read_json(req)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "completed", "detail": "No record for this SHA-256 in CIRCL hashlookup."}
        raise
    if not isinstance(payload, dict) or payload.get("SHA-256", "").lower() != hash_value.lower():
        raise ValueError("Unexpected CIRCL hashlookup response")
    source = str(payload.get("source") or payload.get("db") or "known-file database")[:80]
    # A CIRCL match is known-file context, not a malware verdict.
    return {"status": "completed", "detail": f"Hash record found in CIRCL hashlookup ({source}); this does not indicate malware."}


def _malwarebazaar(hash_value):
    key = malwarebazaar_key()
    if not key:
        return {"status": "unavailable", "detail": "MalwareBazaar is not configured."}
    body = urllib.parse.urlencode({"query": "get_info", "hash": hash_value}).encode("ascii")
    req = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/", data=body,
        headers={"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "NexGuard/1.0"},
    )
    payload = _read_json(req)
    if not isinstance(payload, dict):
        raise ValueError("Unexpected MalwareBazaar response")
    status = payload.get("query_status")
    if status == "hash_not_found":
        return {"status": "completed", "detail": "No matching known malware sample in MalwareBazaar."}
    if status != "ok" or not isinstance(payload.get("data"), list):
        raise ValueError("MalwareBazaar did not return a valid hash result")
    sample = payload["data"][0] if payload["data"] else {}
    family = str(sample.get("signature") or "")[:80]
    detail = "SHA-256 matched a sample listed in MalwareBazaar."
    if family:
        detail += f" Reported family/signature: {family}."
    return {"status": "warning_found", "detail": detail}


def lookup_sha256(hash_value, consent=False, store=None):
    """Return provider statuses and evidence. Calls are impossible without literal True consent."""
    consent = consent is True
    cfg = configured()
    statuses = {
        "circl_hashlookup": "not_run" if not consent else "failed",
        "malwarebazaar": "not_run" if not consent else ("failed" if cfg["malwarebazaar"] else "unavailable"),
    }
    details = {
        "circl_hashlookup": "Not run because external hash lookup consent is off." if not consent else "CIRCL lookup failed.",
        "malwarebazaar": "Not run because external hash lookup consent is off." if not consent else "MalwareBazaar is not configured.",
    }
    cached_providers = []
    attempted_providers = set()
    if consent and len(hash_value) == 64 and all(c in '0123456789abcdef' for c in hash_value.lower()):
        for provider, call in (("circl_hashlookup", _circl), ("malwarebazaar", _malwarebazaar)):
            if provider == "malwarebazaar" and not cfg[provider]:
                continue
            try:
                result, cached = guard.run(provider, hash_value.lower(), lambda: call(hash_value), store)
                if cached:
                    cached_providers.append(provider)
                else:
                    attempted_providers.add(provider)
                statuses[provider] = result["status"]
                details[provider] = result["detail"]
            except guard.LookupStopped as exc:
                if exc.attempted:
                    attempted_providers.add(provider)
                statuses[provider] = exc.status
                details[provider] = f"{provider} lookup did not complete ({exc.status})."
            except (TimeoutError, urllib.error.URLError) as exc:
                if isinstance(exc, urllib.error.URLError) and "timed out" in str(exc.reason).lower():
                    statuses[provider] = "timed_out"
                    details[provider] = f"{provider} lookup timed out."
                else:
                    statuses[provider] = "failed"
                    details[provider] = f"{provider} lookup failed or was rate-limited."
            except Exception:
                statuses[provider] = "failed"
                details[provider] = f"{provider} returned an invalid or failed response."

    engines = [
        {"id": "circl_hashlookup", "name": "CIRCL hashlookup", "scope": "external",
         "status": statuses["circl_hashlookup"], "detail": details["circl_hashlookup"]},
        {"id": "malwarebazaar", "name": "MalwareBazaar hash reputation", "scope": "external",
         "status": statuses["malwarebazaar"], "detail": details["malwarebazaar"]},
    ]
    indicators = []
    if statuses["malwarebazaar"] == "warning_found":
        indicators.append({
            "type": "known_malware_hash", "severity": "high",
            "title": "File hash matches a known malware sample",
            "evidence": details["malwarebazaar"], "source": "MalwareBazaar",
        })
    ran = [e["name"] for e in engines if e["status"] in ("completed", "warning_found")]
    summary = ("Only this file's SHA-256 fingerprint was sent to the external provider(s); file contents were not uploaded. "
               "A hash can still identify a known file. " if attempted_providers else
               "No new external hash request was made. ")
    summary += ("Providers that completed: " + ", ".join(ran) + ".") if ran else (
        "No external hash lookup completed; local checks still ran."
    )
    if not consent:
        summary = "External hash lookups were not run because consent is off. The file itself was not sent to any reputation provider."
    normalized = []
    for provider in ("circl_hashlookup", "malwarebazaar"):
        old_status = statuses[provider]
        status = {
            "completed": "ok", "warning_found": "ok", "unavailable": "not_configured",
            "not_run": "skipped_no_consent" if not consent else "not_run",
        }.get(old_status, old_status)
        verdict = "context" if provider == "circl_hashlookup" and old_status == "completed" else (
            "match" if old_status == "warning_found" else
            "no_match" if old_status == "completed" else "unknown"
        )
        normalized.append(provider_result(
            provider, status, verdict=verdict, summary=details[provider],
            data_sent="sha256_only" if provider in attempted_providers else "none",
            cached=provider in cached_providers,
        ))
    return {
        "consented": consent,
        "data_sent": "sha256_only" if attempted_providers else "none",
        "configured": cfg,
        "ran": ran,
        "cached": cached_providers,
        "statuses": statuses,
        "details": details,
        "provider_results": normalized,
        "summary": summary,
        "engines": engines,
        "indicators": indicators,
    }
