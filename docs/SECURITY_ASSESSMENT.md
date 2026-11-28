# Security assessment

The development assessment covered role enforcement, CSRF and session cookies, lockout, API token separation, request bounds, path-independent uploads, XML DTD rejection, stored XSS escaping, CSV formula protection, evidence-safe retention, SQLite integrity checking, and bounded agent results.

Ruff and Bandit were run against project source. Bandit reported potential dynamic SQL findings that were manually reviewed. Dynamic query identifiers come from fixed Python allowlists or normalized schema keys, with input data bound as parameters. The hardcoded-credential heuristic also flagged a CSRF field name, which was centralized as a constant.

The initial installed-environment dependency scan flagged pip 26.1.2 for PYSEC-2026-3721. The workspace environment was upgraded to pip 26.3. A repeat strict scan reported no known vulnerabilities. Installation scripts now upgrade pip before resolving application dependencies.

The deployment assumes a trusted host owner and single site. Audit records and log evidence share the local database and are not tamper-evident. The assessment did not include an independent penetration test, live provider credential tests, sustained hostile load or forensic validation of all source formats.
