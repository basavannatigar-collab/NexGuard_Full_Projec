# Owner & Legal Review Notes (Internal Only)

Moved out of the public Privacy page so internal environment variable names and launch checklist items are never rendered on the live site.

## Retention environment variables
- `COMPLAINT_RETENTION_DAYS` (default `90`, configurable `1–365`)
- `NEXGUARD_FEEDBACK_RETENTION_DAYS` (default `90`, configurable `1–365`)

## Owner / legal review items before public launch
Before deploying publicly beyond academic/local use, the project owner must confirm:
1. Applicable regional privacy laws (for example India DPDP Act, GDPR, or CCPA/CPRA).
2. Operator entity name and dedicated privacy contact email.
3. Hosting/proxy access-log retention policies.
4. Commercial API licensing (Google Safe Browsing v4 and OpenPhish Community disallow commercial use).
5. Account deletion flow tested against the database and backups used by the public deployment.

