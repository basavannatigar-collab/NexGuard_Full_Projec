# NexGuard provider shortlist

This is the deliberately small provider set selected for the current prototype. A reputation lookup is not an additional antivirus engine, and “no match” never proves that a file or URL is safe.

| Check | Current status | What it does | Data sent / conditions |
|---|---|---|---|
| Local YARA rules | Implemented locally | Matches file content against the configured ruleset | File stays on the NexGuard backend. Rule coverage depends on installed/current rules. |
| CIRCL hashlookup | Implemented, explicit opt-in | Finds known-file catalog metadata; does not say malware/benign | SHA-256 only. Free, best-effort; CC-BY attribution applies. |
| MalwareBazaar hash lookup | Implemented when key is configured, explicit opt-in | Checks whether a SHA-256 is listed as a known malware sample | SHA-256 only; `MALWAREBAZAAR_AUTH_KEY` stays server-side. Community API fair-use terms apply; for-profit use may require a paid subscription. |
| Local URL threat feeds | Already implemented | Matches URL/domain indicators against downloaded local feeds such as URLhaus and phishing feeds | The submitted URL is checked locally; feed refresh downloads the feed separately. |
| PhishTank URL lookup | Already implemented, explicit opt-in | Checks a URL against PhishTank’s phishing service | Full submitted URL is shared when opted in; API key and rate limits apply. |
| Google Safe Browsing | Existing optional integration | Checks URL reputation | Full URL is shared when opted in; Google documents Safe Browsing API as non-commercial and requires user-facing attribution/warnings. |

## Deferred

- **YARAify and MetaDefender Cloud:** not enabled. Full file scanning means sending file contents to another provider. NexGuard would need a separate file-upload consent flow, clear provider-specific retention/sharing disclosure, and a verified product-use/quota review.
- **VirusTotal Public API:** not selected for production integration. Its public API is rate-limited and disallowed in commercial products/services.
- **OpenPhish Community feed:** currently used only as a local downloaded feed when configured; its community feed terms restrict commercial use.
- **Google Safe Browsing:** existing URL lookup remains appropriate only for a non-commercial deployment under its stated terms. A commercial deployment needs a separately reviewed option.

## Privacy behavior implemented for file hashes

- External file hash lookups are unchecked by default on both the file and APK pages.
- The backend accepts only an explicit `allow_external_lookups=true` multipart field before making provider requests.
- NexGuard computes SHA-256 locally and sends that digest only. It never uploads file bytes to CIRCL or MalwareBazaar.
- Opted-in and local-only cache entries use different keys; an external result cannot satisfy a request made without consent.
- External hash results are refreshed after the configured external-cache period. Failures/timeouts are not reused as valid cached results.
- Reports distinguish provider status and describe the CIRCL record as catalog context rather than a malware verdict.

## Authoritative references

- [CIRCL hashlookup service, license, and meaning of a match](https://www.circl.lu/services/hashlookup/)
- [MalwareBazaar API and SHA-256 query](https://bazaar.abuse.ch/api/)
- [MalwareBazaar fair-use/commercial terms](https://bazaar.abuse.ch/faq/)
- [MetaDefender API quotas](https://www.opswat.com/docs/mdcloud/v-4/integrations/public-apis)
- [YARAify Community API and fair-use terms](https://yaraify.abuse.ch/api/)
- [VirusTotal Public API limits and restrictions](https://docs.virustotal.com/reference/public-vs-premium-api)
- [Google Safe Browsing usage restrictions](https://developers.google.com/safebrowsing/v4/usage-limits)
