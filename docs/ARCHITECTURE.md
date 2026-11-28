# Architecture

| Module | Responsibility |
| --- | --- |
| app.db | SQLite connections, WAL, transactional versioned migrations and consistent online copies |
| app.security | Flask-Login, Flask-WTF CSRF, rate limits, roles and auditing |
| app.parsers and app.ingest | Stream adapters, UTF-8 validation, UTC normalization, deduplication and batch writes |
| app.detection and app.correlation | Validated rules, threshold windows, alert aggregation and sequence correlation |
| app.web and app.operations | Server-rendered investigation pages, case mutations and report generation |
| app.collectors and app.maintenance | Single polling worker, secure CLI and backup lifecycle |
| app.integrations and app.notifications | External integration boundaries and notification delivery |
| integrations.hermes | Optional standalone stdio MCP process consuming the token-scoped read API |

Direct SQLite access makes transaction boundaries explicit and supports SQLite online backup. Event, asset, alert and evidence writes share a transaction. A monitored batch commits its new checkpoint in the same transaction. Manual and remote imports commit every 200 records. If they fail later, prior batches remain committed and can be retried with identical records. The web UI uses Jinja and local CSS. Analyst-triggered uploads and authenticated POST requests perform analysis synchronously.

Evidence is normalized and stored in SQLite. Hosts default to auto-discovered assets. Risk is capped at 100 and sums business criticality multiplied by 10, highest imported CVSS multiplied by 4, and five points per unresolved alert up to 30 points. Vulnerability presence and alert coincidence alone establish neither exploitation nor causation.

The retention command deletes old unlinked events in 1,000-row batches. Evidence referenced by any alert is retained. SQLite may keep allocated pages for reuse after cleanup.
