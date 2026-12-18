# NexGuard URL Scanner Offline Matrix

## Scope and method

Executed in the NexGuard workspace open in Antigravity, using Flask's local test client against the current backend and local URL analyzer. This was a string-analysis test: no URL was clicked, fetched, resolved, or opened. Every request set `allow_external_lookups: false`; the test replaced `urllib.request.urlopen` with a function that raises if any outbound call is attempted. A temporary SQLite database isolated the run from the user's scan history. The local threat feed was read from disk only.

Synthetic test set: 91 fake-pattern URLs expected to produce at least one warning; 10 malformed/unsupported URLs expected to return HTTP 400; 5 well-known legitimate controls expected to avoid HIGH/CRITICAL. 0 valid local threat-feed records were also tested; malformed feed rows rejected by URL validation are counted separately. Target text is omitted and represented only by a SHA-256 prefix.

## Summary

- Fake-pattern warning checks: **91/91 passed**.
- Malformed input validation: **10/10 passed**.
- Legitimate control HIGH/CRITICAL false positives: **0/5** (expected 0).
- Local feed samples matched: **0/0**.
- Malformed local feed rows rejected during sample selection: **0**.
- Outbound network calls blocked by test harness: **0 attempted** (expected 0).
- Local feed at run time: **0** unique entries; age **0.0 days**.
- A `LOW` result or zero local findings is not proof that a URL is safe; these synthetic `.invalid` cases do not measure real-world reputation coverage.

## Synthetic URL results

Shortener entries use synthetic paths on known shortener hostnames; they were not opened. Long values are abbreviated in this table; the reported input length is exact.

| # | Category | Input (not opened) | HTTP | Risk | Findings | Result |
|---:|---|---|---:|---|---|---|
| 1 | Phishing wording | `https://secure-login-verify-001.invalid/login` | 200 | LOW | Alarming words in the site name | PASS |
| 2 | Phishing wording | `https://account-update-002.invalid/verify` | 200 | LOW | Alarming words in the site name | PASS |
| 3 | Phishing wording | `http://bank-kyc-confirm-003.invalid/confirm` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name | PASS |
| 4 | Phishing wording | `https://customer-care-refund-004.invalid/support` | 200 | LOW | Fake Support wording in the site name | PASS |
| 5 | Phishing wording | `https://wallet-password-reset-005.invalid/login` | 200 | LOW | Alarming words in the site name | PASS |
| 6 | Phishing wording | `https://investment-double-money-006.invalid/claim` | 200 | LOW | Investment wording in the site name | PASS |
| 7 | Phishing wording | `https://online-sbi-kyc-007.invalid/update` | 200 | MEDIUM | May imitate Sbi, Alarming words in the site name | PASS |
| 8 | Phishing wording | `http://upi-refund-collect-008.invalid/receive` | 200 | LOW | Link is not encrypted (HTTP) | PASS |
| 9 | Phishing wording | `https://amazon-prize-winner-009.invalid/claim` | 200 | MEDIUM | May imitate Amazon, Giveaway / Shopping wording in the site name | PASS |
| 10 | Phishing wording | `https://job-telegram-daily-payment-010.invalid/register` | 200 | LOW | Job Scam wording in the site name | PASS |
| 11 | Brand lookalike / typosquat | `https://paypa1-secure-011.invalid/login` | 200 | MEDIUM | May imitate Paypal, Alarming words in the site name | PASS |
| 12 | Brand lookalike / typosquat | `https://arnazon-offer-012.invalid/signin` | 200 | MEDIUM | May imitate Amazon | PASS |
| 13 | Brand lookalike / typosquat | `https://faceb00k-support-013.invalid/login` | 200 | MEDIUM | May imitate Facebook | PASS |
| 14 | Brand lookalike / typosquat | `https://micros0ft-verify-014.invalid/account` | 200 | MEDIUM | May imitate Microsoft, Alarming words in the site name | PASS |
| 15 | Brand lookalike / typosquat | `https://go0gle-security-015.invalid/oauth` | 200 | MEDIUM | May imitate Google | PASS |
| 16 | Brand lookalike / typosquat | `https://app1e-id-016.invalid/confirm` | 200 | MEDIUM | May imitate Apple | PASS |
| 17 | Brand lookalike / typosquat | `https://paytm-wallet-017.invalid/kyc` | 200 | MEDIUM | May imitate Paytm, Alarming words in the site name | PASS |
| 18 | Brand lookalike / typosquat | `https://phonepe-refund-018.invalid/collect` | 200 | MEDIUM | May imitate Phonepe | PASS |
| 19 | Brand lookalike / typosquat | `https://amaz0n-prime-019.invalid/login` | 200 | MEDIUM | May imitate Amazon | PASS |
| 20 | Brand lookalike / typosquat | `https://flipkart-rewards-020.invalid/claim` | 200 | MEDIUM | May imitate Flipkart | PASS |
| 21 | Deceptive subdomain chain | `https://paypal.com.security-check-021.invalid/login` | 200 | MEDIUM | May imitate Paypal | PASS |
| 22 | Deceptive subdomain chain | `https://login.amazon.com.account-022.invalid/verify` | 200 | MEDIUM | May imitate Amazon, Alarming words in the site name, Too many sub-parts | PASS |
| 23 | Deceptive subdomain chain | `https://secure.microsoft.com-update-023.invalid/auth` | 200 | MEDIUM | May imitate Microsoft, Alarming words in the site name | PASS |
| 24 | Deceptive subdomain chain | `https://accounts.google.com.verify-024.invalid/signin` | 200 | MEDIUM | May imitate Google, Alarming words in the site name, Too many sub-parts | PASS |
| 25 | Deceptive subdomain chain | `https://appleid.apple.com-reset-025.invalid/password` | 200 | MEDIUM | May imitate Apple | PASS |
| 26 | Deceptive subdomain chain | `https://sbi.co.in.kyc-026.invalid/account` | 200 | MEDIUM | May imitate Sbi, Alarming words in the site name, Too many sub-parts | PASS |
| 27 | Deceptive subdomain chain | `https://bank.phonepe.com.refund-027.invalid/claim` | 200 | MEDIUM | May imitate Phonepe, Too many sub-parts | PASS |
| 28 | Deceptive subdomain chain | `https://netflix.com.billing-028.invalid/update` | 200 | MEDIUM | May imitate Netflix | PASS |
| 29 | Deceptive subdomain chain | `https://facebook.com.helpdesk-029.invalid/support` | 200 | MEDIUM | May imitate Facebook | PASS |
| 30 | Deceptive subdomain chain | `https://icicibank.com.verify-030.invalid/login` | 200 | MEDIUM | May imitate Icicibank, Alarming words in the site name | PASS |
| 31 | Reserved IPv4 literal | `http://192.0.2.1/login?case=1` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 32 | Reserved IPv4 literal | `http://192.0.2.2/login?case=2` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 33 | Reserved IPv4 literal | `http://192.0.2.3/login?case=3` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 34 | Reserved IPv4 literal | `http://192.0.2.4/login?case=4` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 35 | Reserved IPv4 literal | `http://192.0.2.5/login?case=5` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 36 | Reserved IPv4 literal | `http://192.0.2.6/login?case=6` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 37 | Reserved IPv4 literal | `http://192.0.2.7/login?case=7` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 38 | Reserved IPv4 literal | `http://192.0.2.8/login?case=8` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 39 | Reserved IPv4 literal | `http://192.0.2.9/login?case=9` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 40 | Reserved IPv4 literal | `http://192.0.2.10/login?case=10` | 200 | MEDIUM | Numbers instead of a name, Link is not encrypted (HTTP) | PASS |
| 41 | User-info @ destination trick | `https://paypal.com@evil-001.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 42 | User-info @ destination trick | `https://accounts.google.com@evil-002.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 43 | User-info @ destination trick | `https://amazon.com@evil-003.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 44 | User-info @ destination trick | `https://microsoft.com@evil-004.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 45 | User-info @ destination trick | `https://appleid.apple.com@evil-005.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 46 | User-info @ destination trick | `https://sbi.co.in@evil-006.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 47 | User-info @ destination trick | `https://bank.example.invalid@evil-007.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 48 | User-info @ destination trick | `https://support.example.invalid@evil-008.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 49 | User-info @ destination trick | `https://login.example.invalid@evil-009.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 50 | User-info @ destination trick | `https://secure.example.invalid@evil-010.invalid/login` | 200 | MEDIUM | Contains @ before the site name | PASS |
| 51 | Punycode / IDN marker | `https://xn--pypal-4ve.invalid/login` | 200 | MEDIUM | Look-alike characters | PASS |
| 52 | Punycode / IDN marker | `https://xn--80ak6aa92e.invalid/account` | 200 | MEDIUM | Look-alike characters | PASS |
| 53 | Punycode / IDN marker | `https://xn--paypa1-login-031.invalid/verify` | 200 | MEDIUM | Look-alike characters, May imitate Paypal, Alarming words in the site name | PASS |
| 54 | Punycode / IDN marker | `https://xn--micros0ft-032.invalid/auth` | 200 | MEDIUM | Look-alike characters, May imitate Microsoft | PASS |
| 55 | Punycode / IDN marker | `https://xn--gogle-033.invalid/signin` | 200 | MEDIUM | Look-alike characters | PASS |
| 56 | Punycode / IDN marker | `https://xn--faceb00k-034.invalid/login` | 200 | MEDIUM | Look-alike characters, May imitate Facebook | PASS |
| 57 | Punycode / IDN marker | `https://xn--bank-kyc-035.invalid/confirm` | 200 | MEDIUM | Look-alike characters, Alarming words in the site name | PASS |
| 58 | Punycode / IDN marker | `https://xn--secure-update-036.invalid/reset` | 200 | MEDIUM | Look-alike characters, Alarming words in the site name | PASS |
| 59 | Punycode / IDN marker | `https://xn--wallet-verify-037.invalid/login` | 200 | MEDIUM | Look-alike characters, Alarming words in the site name | PASS |
| 60 | Punycode / IDN marker | `https://xn--prize-claim-038.invalid/claim` | 200 | MEDIUM | Look-alike characters, Giveaway / Shopping wording in the site name | PASS |
| 61 | Shortener host (synthetic path) | `https://bit.ly/nexguard-test-041` | 200 | LOW | Shortened link | PASS |
| 62 | Shortener host (synthetic path) | `https://tinyurl.com/nexguard-test-042` | 200 | LOW | Shortened link | PASS |
| 63 | Shortener host (synthetic path) | `https://t.co/nexguard-test-043` | 200 | LOW | Shortened link | PASS |
| 64 | Shortener host (synthetic path) | `https://goo.gl/nexguard-test-044` | 200 | LOW | Shortened link | PASS |
| 65 | Shortener host (synthetic path) | `https://is.gd/nexguard-test-045` | 200 | LOW | Shortened link | PASS |
| 66 | Shortener host (synthetic path) | `https://cutt.ly/nexguard-test-046` | 200 | LOW | Shortened link | PASS |
| 67 | Shortener host (synthetic path) | `https://rb.gy/nexguard-test-047` | 200 | LOW | Shortened link | PASS |
| 68 | Shortener host (synthetic path) | `https://shorturl.at/nexguard-test-048` | 200 | LOW | Shortened link | PASS |
| 69 | Shortener host (synthetic path) | `https://ow.ly/nexguard-test-049` | 200 | LOW | Shortened link | PASS |
| 70 | Shortener host (synthetic path) | `https://buff.ly/nexguard-test-050` | 200 | LOW | Shortened link | PASS |
| 71 | HTTP / unusual port | `http://secure-login-51.invalid:8051/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 72 | HTTP / unusual port | `http://secure-login-52.invalid:8052/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 73 | HTTP / unusual port | `http://secure-login-53.invalid:8053/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 74 | HTTP / unusual port | `http://secure-login-54.invalid:8054/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 75 | HTTP / unusual port | `http://secure-login-55.invalid:8055/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 76 | HTTP / unusual port | `http://secure-login-56.invalid:8056/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 77 | HTTP / unusual port | `http://secure-login-57.invalid:8057/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 78 | HTTP / unusual port | `http://secure-login-58.invalid:8058/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 79 | HTTP / unusual port | `http://secure-login-59.invalid:8059/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 80 | HTTP / unusual port | `http://secure-login-60.invalid:8060/verify` | 200 | LOW | Link is not encrypted (HTTP), Alarming words in the site name, Unusual port number | PASS |
| 81 | Encoded / long redirect | `https://account-verify-61.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token=aaaaaaaaaaaaaaaaaaaaaaaaa… [input length 316]` | 200 | LOW | Alarming words in the site name, Very long link | PASS |
| 82 | Encoded / long redirect | `https://account-verify-62.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token=aaaaaaaaaaaaaaaaaaaaaaaaa… [input length 317]` | 200 | LOW | Alarming words in the site name, Very long link | PASS |
| 83 | Encoded / long redirect | `https://account-verify-63.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token=aaaaaaaaaaaaaaaaaaaaaaaaa… [input length 318]` | 200 | LOW | Alarming words in the site name, Very long link | PASS |
| 84 | Encoded / long redirect | `https://account-verify-64.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token=aaaaaaaaaaaaaaaaaaaaaaaaa… [input length 319]` | 200 | LOW | Alarming words in the site name, Very long link | PASS |
| 85 | Encoded / long redirect | `https://account-verify-65.invalid/path?next=https%3A%2F%2Fbank.invalid%2Flogin&token=aaaaaaaaaaaaaaaaaaaaaaaaa… [input length 320]` | 200 | LOW | Alarming words in the site name, Very long link | PASS |
| 86 | Credential-bearing authority | `https://user:password@secure-login-101.invalid/auth` | 200 | MEDIUM | Contains @ before the site name, Alarming words in the site name | PASS |
| 87 | Nested redirect target | `https://redirect-verify-102.invalid/?next=https%3A%2F%2Fbank.invalid%2Flogin` | 200 | LOW | Alarming words in the site name | PASS |
| 88 | Login on unusual port | `https://secure-login-103.invalid:8443/account` | 200 | LOW | Alarming words in the site name, Unusual port number | PASS |
| 89 | Punycode brand spelling | `https://xn--pple-43d.invalid/verify` | 200 | MEDIUM | Look-alike characters | PASS |
| 90 | Mixed-script IDN label | `https://xn--80ak6aa92e.invalid/update` | 200 | MEDIUM | Look-alike characters | PASS |
| 91 | Payment and KYC language | `https://instant-refund-kyc-105.invalid/collect` | 200 | LOW | Alarming words in the site name | PASS |
| 92 | Noncanonical decimal IPv4 literal | `http://2130706433/login` | 400 | UNKNOWN | — | PASS |
| 93 | Noncanonical hexadecimal IPv4 literal | `http://0x7f000001/login` | 400 | UNKNOWN | — | PASS |
| 94 | Unsupported IPv6 literal | `http://[2001:db8::1]/account` | 400 | UNKNOWN | — | PASS |
| 95 | Overlong DNS label | `https://verify-verify-verify-verify-verify-verify-verify-verify-verify-verify-verify-verify-104.invalid/login` | 400 | UNKNOWN | — | PASS |
| 96 | Malformed / empty | `(empty)` | 400 | UNKNOWN | — | PASS |
| 97 | Malformed / plain text | `not a url` | 400 | UNKNOWN | — | PASS |
| 98 | Malformed / javascript scheme | `javascript:alert(1)` | 400 | UNKNOWN | — | PASS |
| 99 | Malformed / missing host | `http://` | 400 | UNKNOWN | — | PASS |
| 100 | Malformed / invalid host | `https://.` | 400 | UNKNOWN | — | PASS |
| 101 | Malformed / over-length URL | `https://example.invalid/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa… [input length 2074]` | 400 | UNKNOWN | — | PASS |
| 102 | Legitimate control (string only; never visited) | `https://www.google.com` | 200 | LOW | — | PASS |
| 103 | Legitimate control (string only; never visited) | `https://github.com` | 200 | LOW | — | PASS |
| 104 | Legitimate control (string only; never visited) | `https://www.wikipedia.org` | 200 | LOW | — | PASS |
| 105 | Legitimate control (string only; never visited) | `https://www.microsoft.com` | 200 | LOW | — | PASS |
| 106 | Legitimate control (string only; never visited) | `https://www.rbi.org.in` | 200 | LOW | — | PASS |

## Local threat-feed sample results

Raw feed targets are intentionally omitted from this report so they are not accidentally clicked.

| Sample | SHA-256 prefix | HTTP | Local threat match | Risk | External lookups | Result |
|---:|---|---:|---|---|---|---|

## Scanner layer review

- **Local threat blocklist:** current analyzer loads a local host set and normalized full-URL set from the feed, and checks both the parsed host and normalized URL. This run scanned 0 syntactically valid feed samples; 0 matched and produced CRITICAL as expected. It also safely rejected 0 malformed feed rows. Feed provenance, update cadence, and worldwide coverage are not verified here.
- **URL structure heuristics:** current checks include HTTP, IPv4 literals, user-info `@`, `xn--` markers, known shorteners, selected risky TLDs, brand/leetspeak mentions, scam keywords, long hosts/URLs, custom ports, and redirect parameters. The output table shows which ones fired per sample.
- **Google Safe Browsing / PhishTank / RDAP:** all matrix scans had consent off; provider calls did not run. This validates the no-consent path only, not provider credentials or response correctness. The current host capability panel should be consulted for live configuration; no provider/vendor coverage is inferred from this test.
- **Risk mapping:** scan results are reported using NexGuard's current risk output. Confirmed local-feed matches should be CRITICAL; heuristic warnings contribute risk but are not proof of maliciousness. The legitimate controls are included to check for HIGH/CRITICAL false positives only.
- **Consent and cache isolation:** every scan was local-only. The API's local/external cache keys are separate in `Backend/main.py`; dedicated mocked consent/cache tests are in `Backend/test_improvements.py` and should be run separately for full cache-path coverage.
- **Input validation:** malformed and explicitly unsupported host encodings are expected to return HTTP 400. IPv6 literals and noncanonical numeric IP forms are currently rejected; the scanner does not claim to analyze those formats. This test checks representative inputs; it is not a fuzzing campaign.

## Failures and limitations

The first matrix pass exposed two detector misses: the compound `account-update` was not among the exact phishing phrases, and `arnazon` uses the common `rn`-for-`m` visual substitution that the brand check did not normalize. The analyzer now recognizes those compound phrases and normalizes `rn`/`vv` before brand comparison. The initial long-redirect fixtures used a literal second `://`, which the input validator correctly rejected; the fixtures were changed to percent-encoded nested URLs. The final run below is after those adjustments.

No matrix expectations failed.

**Feed coverage could not be verified in this run:** the configured local `blocklist.txt` contained no URL entries. Run `python feeds/update_feeds.py` from `Backend` when internet access is available, then rerun this matrix. The empty feed means reputation detections are currently unavailable; synthetic heuristics do not substitute for them.

Synthetic domains under `.invalid` are reserved test strings, not evidence about live sites. Heuristics can miss new or subtle impersonation and can flag benign links; they do not execute pages, inspect page content, follow redirects, or replace browser protection or official threat-intelligence services. An external provider's live status, API terms, rate limits, and delivery were not tested.

## Reproduction

From `NexGuard/Backend`: `python test_url_matrix.py`. The script uses a temporary database, disables external lookups, blocks `urlopen`, and writes this report.
