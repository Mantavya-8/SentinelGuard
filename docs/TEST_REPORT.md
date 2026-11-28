# Verification report

Verification ran on Windows 11 and Python 3.14.6.

| Check | Result |
| --- | --- |
| Pytest | 80 tests passed, including two tests per bundled detection rule |
| Live Waitress and MCP | Login, seeded dashboard and stdio evidence search passed over loopback |
| Hermes Agent v0.17.0 | Temporary isolated config connected and discovered all 12 tools |
| NetGuard 2.1 | Bundled sanitized export imported successfully into an isolated database |
| Ruff | Passed |
| Bandit | Passed with five annotated, reviewed dynamic SQL findings |
| Installed dependencies | pip check passed. Strict pip-audit reported no known vulnerabilities after upgrading pip |
| PowerShell scripts | All three files passed PowerShell syntax parsing |

The tests cover session and RBAC controls, parsing, upload safety, evidence retention, detection thresholds, correlated cases, incident updates and report generation. Backup and restore checks used temporary databases. Threat intelligence and external notification delivery used mocks. Live Windows channel/EVTX collection, Linux/WSL installation, external provider credentials and interactive model-generated investigations remain unverified.
