# NetGuard and static-analysis adapters

Use System health → Import NetGuard findings as an admin. Import a NetGuard 2.1 findings export or sanitized report envelope with up to 500 rows. Existing assets match by exact normalized hostname or unique primary IP. For timestamp-free exports, enter the scan time from the source report. The adapter accepts an explicit CVE and numeric CVSS score when present and preserves the finding title for non-CVE rows.

The normalized array format uses hostname, cve, cvss (0–10 or null), and scanned (ISO 8601 with timezone). Optional service, title and remediation fields are stored. A non-CVE row uses an empty cve and requires a title. Repeated findings with the same asset, CVE, scan time, service and title update the existing row. The adapter targets offline JSON exports. No live NetGuard instance or external account is needed for the import.

The bundled sanitized JSON example from the NetGuard 2.1 checkout was imported into an isolated SentinelGuard database during verification.

For a future REA, Ghidra or malware-analysis importer, use a versioned case attachment with case ID, SHA-256, analyzer name and version, collection timestamp, input provenance, analyst observations and bounded references. Verify authorization for the target case and keep file metadata separate from analyst conclusions. Store only static findings. Keep execution and artifact handling in a separately authorized analysis environment.
