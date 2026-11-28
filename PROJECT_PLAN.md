# SentinelGuard implementation plan

1. Establish the application factory, versioned SQLite schema, authentication and RBAC.
2. Normalize and stream telemetry from files, Windows channels and authenticated senders.
3. Load versioned detection rules and test each against synthetic evidence.
4. Aggregate alerts and correlate authentication sequences.
5. Surface time-filtered metrics and searchable events.
6. Manage assets and incident investigations.
7. Match local IOCs and present ATT&CK coverage.
8. Generate reports and surface notification delivery.
9. Add read-only Hermes tooling and validate NetGuard imports.
10. Exercise the full workflow, measure performance and package the development release.
