# SentinelGuard development release status

Release candidate label: **0.1.0.dev0**. The core ingestion-to-report workflow is implemented. Milestones below record the delivered scope and remaining acceptance work.

| Milestone | Delivered | Remaining limits or verification |
| --- | --- | --- |
| 1. Foundation | App factory, SQLite migrations, roles, secure user CLI, Flask-Login and Flask-WTF | Explicit SQLite queries instead of an ORM |
| 2. Collection | Streaming import, database parse errors, file checkpoints and rotation, token-authenticated API, optional localhost UDP, Windows channel/EVTX export script | Native Windows channels and EVTX samples were not exercised; channel export samples latest records |
| 3. Detection | 32 YAML rules with ingestion tests, matching exceptions, regex timeout, admin enablement and edits | Editor revises bundled rules; only current definition is retained in the rule store |
| 4. Correlation and alerts | Thresholds, distinct-account spray matching, failure-to-success sequence, suppression, evidence, timeline and bulk state changes | Generic multi-stage rule authoring and standalone alert exports remain pending |
| 5. Dashboard | UTC lookback ranges, filters, pagination, refresh, real aggregates and storage health | Local CSS and meter charts instead of Bootstrap and Chart.js |
| 6. Incidents and assets | Lifecycle, analyst assignment, case linking, playbooks, findings and asset risk | Each asset has one configured primary IP; case updates are user-driven |
| 7. Intelligence and ATT&CK | Local IOC matching, opt-in provider lookups, response cache and curated ATT&CK v20.1 mappings | Live provider calls and automated retry/backoff remain unverified or pending |
| 8. Reporting and notifications | PDF, CSV and JSON report types; in-app alerts, opt-in SMTP/webhook dispatch, delivery retries | External delivery verified through mocks; no per-user preferences or test-send page |
| 9. Integrations | Read-only MCP with 12 tools discovered by Hermes, verified import of NetGuard's bundled sanitized report, REA extension design | Interactive Hermes investigation and live NetGuard validation remain pending |
| 10. Hardening and release | Automated tests, dependency audit, lint, security review, benchmarks, CI and release packaging | No independent assessment or deployed GitHub CI run |

See [verification](docs/TEST_REPORT.md), [performance results](docs/PERFORMANCE_REPORT.md) and [security assessment](docs/SECURITY_ASSESSMENT.md). Upload and remote ingestion analyze synchronously. The background worker handles configured file and UDP inputs and external notification delivery. Administrative configuration uses environment variables and dedicated management pages.
