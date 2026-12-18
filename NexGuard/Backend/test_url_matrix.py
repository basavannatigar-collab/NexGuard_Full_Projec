"""Offline URL scanner matrix for NexGuard.

All synthetic test domains use the reserved .invalid TLD. The test submits URL
strings to Flask's local test client; it never visits or resolves any target.
External lookups are explicitly disabled and urlopen is blocked during the run.
Run from Backend with: python test_url_matrix.py
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BACKEND = Path(__file__).resolve().parent
REPO = BACKEND.parent
REPORT = REPO / "docs" / "URL_SCANNER_AUDIT.md"
FEED = BACKEND / "feeds" / "blocklist.txt"

# This is an offline audit/report generator, not a unittest module. Importing
# it during discovery must not replace the environment and database used by
# test_improvements.py.
if __name__ != "__main__":
    raise unittest.SkipTest("Run test_url_matrix.py directly; it is an audit script.")

sys.path.insert(0, str(BACKEND))
import test_bootstrap  # noqa: F401, before importing application modules
# Isolated DB; use the checked-in local feed and disable optional integrations.
_tmp = tempfile.TemporaryDirectory(prefix="nexguard-url-matrix-")
os.environ["NEXGUARD_DB"] = str(Path(_tmp.name) / "matrix.sqlite3")
os.environ["NEXGUARD_BLOCKLIST"] = str(FEED)
os.environ["NEXGUARD_PERSISTENCE_MODE"] = "sqlite_local"
os.environ["NEXGUARD_DEPLOYMENT_MODE"] = "local_backend"
os.environ["SMTP_USER"] = ""
os.environ["SMTP_APP"] = ""
os.environ["GSB_API_KEY"] = ""
os.environ["PHISHTANK_API_KEY"] = ""
sys.path.insert(0, str(BACKEND))

import main  # noqa: E402
from analyzers import url_analyzer  # noqa: E402


def build_matrix():
    cases = []

    def add(category, url, expected="warning"):
        cases.append({"category": category, "url": url, "expected": expected})

    phishing = [
        "https://secure-login-verify-001.invalid/login",
        "https://account-update-002.invalid/verify",
        "http://bank-kyc-confirm-003.invalid/confirm",
        "https://customer-care-refund-004.invalid/support",
        "https://wallet-password-reset-005.invalid/login",
        "https://investment-double-money-006.invalid/claim",
        "https://online-sbi-kyc-007.invalid/update",
        "http://upi-refund-collect-008.invalid/receive",
        "https://amazon-prize-winner-009.invalid/claim",
        "https://job-telegram-daily-payment-010.invalid/register",
    ]
    for url in phishing:
        add("Phishing wording", url)

    lookalikes = [
        "https://paypa1-secure-011.invalid/login",
        "https://arnazon-offer-012.invalid/signin",
        "https://faceb00k-support-013.invalid/login",
        "https://micros0ft-verify-014.invalid/account",
        "https://go0gle-security-015.invalid/oauth",
        "https://app1e-id-016.invalid/confirm",
        "https://paytm-wallet-017.invalid/kyc",
        "https://phonepe-refund-018.invalid/collect",
        "https://amaz0n-prime-019.invalid/login",
        "https://flipkart-rewards-020.invalid/claim",
    ]
    for url in lookalikes:
        add("Brand lookalike / typosquat", url)

    deceptive_subdomains = [
        "https://paypal.com.security-check-021.invalid/login",
        "https://login.amazon.com.account-022.invalid/verify",
        "https://secure.microsoft.com-update-023.invalid/auth",
        "https://accounts.google.com.verify-024.invalid/signin",
        "https://appleid.apple.com-reset-025.invalid/password",
        "https://sbi.co.in.kyc-026.invalid/account",
        "https://bank.phonepe.com.refund-027.invalid/claim",
        "https://netflix.com.billing-028.invalid/update",
        "https://facebook.com.helpdesk-029.invalid/support",
        "https://icicibank.com.verify-030.invalid/login",
    ]
    for url in deceptive_subdomains:
        add("Deceptive subdomain chain", url)

    for index in range(1, 11):
        add("Reserved IPv4 literal", f"http://192.0.2.{index}/login?case={index}")

    brands = [
        "paypal.com", "accounts.google.com", "amazon.com", "microsoft.com",
        "appleid.apple.com", "sbi.co.in", "bank.example.invalid",
        "support.example.invalid", "login.example.invalid", "secure.example.invalid",
    ]
    for index, brand in enumerate(brands, 1):
        add("User-info @ destination trick", f"https://{brand}@evil-{index:03}.invalid/login")

    punycode = [
        "https://xn--pypal-4ve.invalid/login",
        "https://xn--80ak6aa92e.invalid/account",
        "https://xn--paypa1-login-031.invalid/verify",
        "https://xn--micros0ft-032.invalid/auth",
        "https://xn--gogle-033.invalid/signin",
        "https://xn--faceb00k-034.invalid/login",
        "https://xn--bank-kyc-035.invalid/confirm",
        "https://xn--secure-update-036.invalid/reset",
        "https://xn--wallet-verify-037.invalid/login",
        "https://xn--prize-claim-038.invalid/claim",
    ]
    for url in punycode:
        add("Punycode / IDN marker", url)

    shorteners = [
        "https://bit.ly/nexguard-test-041", "https://tinyurl.com/nexguard-test-042",
        "https://t.co/nexguard-test-043", "https://goo.gl/nexguard-test-044",
        "https://is.gd/nexguard-test-045", "https://cutt.ly/nexguard-test-046",
        "https://rb.gy/nexguard-test-047", "https://shorturl.at/nexguard-test-048",
        "https://ow.ly/nexguard-test-049", "https://buff.ly/nexguard-test-050",
    ]
    for url in shorteners:
        add("Shortener host (synthetic path)", url)

    for index in range(51, 61):
        add("HTTP / unusual port", f"http://secure-login-{index}.invalid:{8000 + index}/verify")

    for index in range(61, 66):
        token = "a" * (170 + index)
        add("Encoded / long redirect", f"https://account-verify-{index}.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token={token}")

    additional_edges = [
        ("Credential-bearing authority", "https://user:password@secure-login-101.invalid/auth"),
        ("Nested redirect target", "https://redirect-verify-102.invalid/?next=https%3A%2F%2Fbank.invalid%2Flogin"),
        ("Login on unusual port", "https://secure-login-103.invalid:8443/account"),
        ("Punycode brand spelling", "https://xn--pple-43d.invalid/verify"),
        ("Mixed-script IDN label", "https://xn--80ak6aa92e.invalid/update"),
        ("Payment and KYC language", "https://instant-refund-kyc-105.invalid/collect"),
    ]
    for category, url in additional_edges:
        add(category, url)

    # The validator intentionally rejects noncanonical numeric IP notations,
    # IPv6 literals, and DNS labels over 63 characters. These are parser-boundary
    # cases, not URLs the heuristic engine claims to analyze.
    unsupported_hosts = [
        ("Noncanonical decimal IPv4 literal", "http://2130706433/login"),
        ("Noncanonical hexadecimal IPv4 literal", "http://0x7f000001/login"),
        ("Unsupported IPv6 literal", "http://[2001:db8::1]/account"),
        ("Overlong DNS label", "https://" + "verify-" * 12 + "104.invalid/login"),
    ]
    for category, url in unsupported_hosts:
        add(category, url, "reject")

    malformed = [
        ("empty", ""),
        ("plain text", "not a url"),
        ("javascript scheme", "javascript:alert(1)"),
        ("missing host", "http://"),
        ("invalid host", "https://."),
        ("over-length URL", "https://example.invalid/" + "a" * 2_050),
    ]
    for label, url in malformed:
        add(f"Malformed / {label}", url, "reject")

    controls = [
        "https://www.google.com", "https://github.com", "https://www.wikipedia.org",
        "https://www.microsoft.com", "https://www.rbi.org.in",
    ]
    for url in controls:
        add("Legitimate control (string only; never visited)", url, "no-high-critical")
    return cases


def display_url(url):
    if not url:
        return "(empty)"
    if len(url) > 145:
        return f"{url[:110]}… [input length {len(url)}]"
    return url


def scan_case(client, case):
    main.clear_rate_limits()  # isolate cases from the application's per-minute scan cap
    response = client.post(
        "/api/scan/url",
        json={"url": case["url"], "allow_external_lookups": False},
    )
    body = response.get_json() or {}
    indicators = body.get("indicators") or []
    level = str(body.get("risk_level") or "UNKNOWN").upper()
    if case["expected"] == "warning":
        passed = response.status_code == 200 and bool(indicators)
    elif case["expected"] == "reject":
        passed = response.status_code == 400
    else:
        passed = response.status_code == 200 and level not in ("HIGH", "CRITICAL") and not any(
            item.get("severity") == "high" for item in indicators
        )
    external = body.get("external_lookups") or {}
    if response.status_code == 200 and (external.get("consented") is not False or external.get("ran")):
        passed = False
    return {
        "category": case["category"],
        "url": case["url"],
        "expected": case["expected"],
        "status": response.status_code,
        "level": level,
        "score": body.get("risk_score", body.get("score", "—")),
        "findings": [str(item.get("title") or "Finding") for item in indicators],
        "external_ran": external.get("ran", []),
        "passed": bool(passed),
        "error_code": body.get("error_code", ""),
    }


def scan_feed_samples(client, limit=20):
    samples = []
    rejected_feed_records = 0
    with FEED.open(encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            main.clear_rate_limits()
            response = client.post(
                "/api/scan/url",
                json={"url": url, "allow_external_lookups": False},
            )
            body = response.get_json() or {}
            # Some source feeds contain malformed rows. Confirm those rows are
            # rejected, then continue until we have the requested valid samples.
            if response.status_code == 400 and body.get("error_code") == "INVALID_URL":
                rejected_feed_records += 1
                continue
            indicators = body.get("indicators") or []
            level = str(body.get("risk_level") or "UNKNOWN").upper()
            samples.append({
                "sample": len(samples) + 1,
                "digest": hashlib.sha256(url.encode("utf-8")).hexdigest()[:12],
                "status": response.status_code,
                "matched": any(item.get("type") == "known_bad_url" for item in indicators),
                "risk_level": level,
                "external_ran": (body.get("external_lookups") or {}).get("ran", []),
            })
            if len(samples) >= limit:
                break
    return samples, rejected_feed_records


def write_report(results, feed_samples, rejected_feed_records, blocked_calls, blocklist_status):
    warnings = sum(row["expected"] == "warning" for row in results)
    warning_passes = sum(row["expected"] == "warning" and row["passed"] for row in results)
    rejects = sum(row["expected"] == "reject" for row in results)
    reject_passes = sum(row["expected"] == "reject" and row["passed"] for row in results)
    controls = sum(row["expected"] == "no-high-critical" for row in results)
    control_passes = sum(row["expected"] == "no-high-critical" and row["passed"] for row in results)
    failures = [row for row in results if not row["passed"]]
    feed_passes = sum(sample["matched"] and sample["risk_level"] == "CRITICAL"
                      and sample["status"] == 200 and not sample["external_ran"] for sample in feed_samples)

    lines = [
        "# NexGuard URL Scanner Offline Matrix",
        "",
        "## Scope and method",
        "",
        "Executed in the NexGuard workspace open in Antigravity, using Flask's local test client against the current backend and local URL analyzer. This was a string-analysis test: no URL was clicked, fetched, resolved, or opened. Every request set `allow_external_lookups: false`; the test replaced `urllib.request.urlopen` with a function that raises if any outbound call is attempted. A temporary SQLite database isolated the run from the user's scan history. The local threat feed was read from disk only.",
        "",
        f"Synthetic test set: {warnings} fake-pattern URLs expected to produce at least one warning; {rejects} malformed/unsupported URLs expected to return HTTP 400; {controls} well-known legitimate controls expected to avoid HIGH/CRITICAL. {len(feed_samples)} valid local threat-feed records were also tested; malformed feed rows rejected by URL validation are counted separately. Target text is omitted and represented only by a SHA-256 prefix.",
        "",
        "## Summary",
        "",
        f"- Fake-pattern warning checks: **{warning_passes}/{warnings} passed**.",
        f"- Malformed input validation: **{reject_passes}/{rejects} passed**.",
        f"- Legitimate control HIGH/CRITICAL false positives: **{controls - control_passes}/{controls}** (expected 0).",
        f"- Local feed samples matched: **{feed_passes}/{len(feed_samples)}**.",
        f"- Malformed local feed rows rejected during sample selection: **{rejected_feed_records}**.",
        f"- Outbound network calls blocked by test harness: **{blocked_calls} attempted** (expected 0).",
        f"- Local feed at run time: **{blocklist_status['count']:,}** unique entries; age **{blocklist_status['age_days']} days**.",
        "- A `LOW` result or zero local findings is not proof that a URL is safe; these synthetic `.invalid` cases do not measure real-world reputation coverage.",
        "",
        "## Synthetic URL results",
        "",
        "Shortener entries use synthetic paths on known shortener hostnames; they were not opened. Long values are abbreviated in this table; the reported input length is exact.",
        "",
        "| # | Category | Input (not opened) | HTTP | Risk | Findings | Result |",
        "|---:|---|---|---:|---|---|---|",
    ]
    for index, row in enumerate(results, 1):
        finding = ", ".join(row["findings"]) or "—"
        finding = finding.replace("|", "\\|")
        lines.append(
            f"| {index} | {row['category']} | `{display_url(row['url']).replace('|', '\\|')}` | {row['status']} | {row['level']} | {finding} | {'PASS' if row['passed'] else 'FAIL'} |"
        )

    lines += ["", "## Local threat-feed sample results", "", "Raw feed targets are intentionally omitted from this report so they are not accidentally clicked.", "",
              "| Sample | SHA-256 prefix | HTTP | Local threat match | Risk | External lookups | Result |",
              "|---:|---|---:|---|---|---|---|"]
    for sample in feed_samples:
        passed = sample["matched"] and sample["risk_level"] == "CRITICAL" and sample["status"] == 200 and not sample["external_ran"]
        lines.append(f"| {sample['sample']} | `{sample['digest']}` | {sample['status']} | {'Yes' if sample['matched'] else 'No'} | {sample['risk_level']} | None | {'PASS' if passed else 'FAIL'} |")

    lines += [
        "",
        "## Scanner layer review",
        "",
        f"- **Local threat blocklist:** current analyzer loads a local host set and normalized full-URL set from the feed, and checks both the parsed host and normalized URL. This run scanned {len(feed_samples)} syntactically valid feed samples; {feed_passes} matched and produced CRITICAL as expected. It also safely rejected {rejected_feed_records} malformed feed rows. Feed provenance, update cadence, and worldwide coverage are not verified here.",
        "- **URL structure heuristics:** current checks include HTTP, IPv4 literals, user-info `@`, `xn--` markers, known shorteners, selected risky TLDs, brand/leetspeak mentions, scam keywords, long hosts/URLs, custom ports, and redirect parameters. The output table shows which ones fired per sample.",
        "- **Google Safe Browsing / PhishTank / RDAP:** all matrix scans had consent off; provider calls did not run. This validates the no-consent path only, not provider credentials or response correctness. The current host capability panel should be consulted for live configuration; no provider/vendor coverage is inferred from this test.",
        "- **Risk mapping:** scan results are reported using NexGuard's current risk output. Confirmed local-feed matches should be CRITICAL; heuristic warnings contribute risk but are not proof of maliciousness. The legitimate controls are included to check for HIGH/CRITICAL false positives only.",
        "- **Consent and cache isolation:** every scan was local-only. The API's local/external cache keys are separate in `Backend/main.py`; dedicated mocked consent/cache tests are in `Backend/test_improvements.py` and should be run separately for full cache-path coverage.",
        "- **Input validation:** malformed and explicitly unsupported host encodings are expected to return HTTP 400. IPv6 literals and noncanonical numeric IP forms are currently rejected; the scanner does not claim to analyze those formats. This test checks representative inputs; it is not a fuzzing campaign.",
        "",
        "## Failures and limitations",
        "",
        "The first matrix pass exposed two detector misses: the compound `account-update` was not among the exact phishing phrases, and `arnazon` uses the common `rn`-for-`m` visual substitution that the brand check did not normalize. The analyzer now recognizes those compound phrases and normalizes `rn`/`vv` before brand comparison. The initial long-redirect fixtures used a literal second `://`, which the input validator correctly rejected; the fixtures were changed to percent-encoded nested URLs. The final run below is after those adjustments.",
        "",
    ]
    if failures:
        lines.append("Failures found; review each before relying on this scanner:")
        for row in failures:
            lines.append(f"- **{row['category']}** `{display_url(row['url'])}`: got HTTP {row['status']}, {row['level']}, findings={row['findings'] or 'none'}; expected `{row['expected']}`.")
    else:
        lines.append("No matrix expectations failed.")
    if not feed_samples:
        lines += ["", "**Feed coverage could not be verified in this run:** the configured local `blocklist.txt` contained no URL entries. Run `python feeds/update_feeds.py` from `Backend` when internet access is available, then rerun this matrix. The empty feed means reputation detections are currently unavailable; synthetic heuristics do not substitute for them."]
    lines += [
        "",
        "Synthetic domains under `.invalid` are reserved test strings, not evidence about live sites. Heuristics can miss new or subtle impersonation and can flag benign links; they do not execute pages, inspect page content, follow redirects, or replace browser protection or official threat-intelligence services. An external provider's live status, API terms, rate limits, and delivery were not tested.",
        "",
        "## Reproduction",
        "",
        "From `NexGuard/Backend`: `python test_url_matrix.py`. The script uses a temporary database, disables external lookups, blocks `urlopen`, and writes this report.",
    ]
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return failures, {"warning_passes": warning_passes, "warnings": warnings, "reject_passes": reject_passes,
                      "rejects": rejects, "control_passes": control_passes, "controls": controls,
                      "feed_passes": feed_passes, "feed_total": len(feed_samples),
                      "malformed_feed_rows_rejected": rejected_feed_records}


def main_run():
    global _outbound_attempts
    _outbound_attempts = 0

    def forbid_outbound(*_args, **_kwargs):
        global _outbound_attempts
        _outbound_attempts += 1
        raise AssertionError("External network call attempted during offline URL matrix")

    results = []
    cases = build_matrix()
    with patch.object(url_analyzer.urllib.request, "urlopen", side_effect=forbid_outbound):
        client = main.app.test_client()
        for case in cases:
            results.append(scan_case(client, case))
        feed_samples, rejected_feed_records = scan_feed_samples(client)
    blocklist_status = url_analyzer.blocklist_status()
    failures, summary = write_report(results, feed_samples, rejected_feed_records, _outbound_attempts, blocklist_status)
    print(json.dumps({"report": str(REPORT), "total_cases": len(results), "summary": summary,
                      "failures": failures, "external_calls_attempted": _outbound_attempts}, ensure_ascii=False))
    return 1 if failures or _outbound_attempts else 0


if __name__ == "__main__":
    raise SystemExit(main_run())
