# SentinelGuard

[![SentinelGuard CI](https://github.com/Mantavya-8/SentinelGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mantavya-8/SentinelGuard/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-pytest--cov-blue)](docs/TEST_REPORT.md)

SentinelGuard is a Windows-first, local mini SIEM. Import logs, investigate evidence-backed detections, manage incidents and export reports from a single Flask application with a SQLite database. The offline workflow requires no agent, container or API key.

**Release v0.1.0.** See [project status](PROJECT_STATUS.md) for the implemented scope and remaining verification.

## Windows quick start

Run these from the project directory in PowerShell with Python 3.11 or newer. Installation downloads dependencies. Subsequent core use works offline.

```
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
.\.venv\Scripts\python.exe -m flask --app app create-user admin
powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
```


Open [SentinelGuard on localhost](http://127.0.0.1:8080) and sign in with the password you entered. Passwords must have at least 12 characters. The default session key and database are created under the instance directory.

## Container quick start

The fastest path to a seeded local demo is:

```
docker compose up --build
```

Open http://127.0.0.1:8080 and sign in with **demo-admin / DemoAdmin123!**.
The SQLite database is kept in the `sentinelguard-data` volume.
The first startup may take several seconds while the synthetic demo pack is
loaded. Check readiness with `docker compose ps`; the service should show
`healthy`.

The container port is bound to loopback by default. To deliberately expose the
demo on a LAN, set the bind address explicitly before starting it:

```
$env:SENTINELGUARD_BIND_ADDRESS = "0.0.0.0"
docker compose up --build
```

This is only appropriate for an isolated demonstration. The demo prints a
warning at startup and uses a fixed credential; never expose it with real
telemetry or reuse that password.

## Local seeded demo

To run locally without Docker, use the included synthetic dataset:

```
.\.venv\Scripts\python.exe demo_pack\load_demo.py
```

Open http://127.0.0.1:8083 and sign in with **demo-admin / DemoAdmin123!**.
The demo uses `instance/demo_pack`, so it does not modify the default database.

## Linux and WSL

```
sh scripts/install.sh
.venv/bin/python -m flask --app app create-user admin
.venv/bin/python run.py
```


For Windows event channels, run the Windows collector on Windows. See [collector documentation](docs/COLLECTORS.md).

## Workflow demo

The recording follows a synthetic Windows log from upload and detection through alert review, incident creation, and PDF export.

![SentinelGuard workflow demo](docs/screenshots/workflow-demo.gif)

## Screenshots

Captured from the running application with synthetic log data.

**SOC overview**

![SentinelGuard SOC overview showing event activity, alert severity, recent alerts and open incidents](docs/screenshots/soc-overview-current.png)

**Event explorer**

![SentinelGuard event explorer showing log search, filters and event records](docs/screenshots/event-explorer-current.png)

**Alerts**

![SentinelGuard alerts showing severity, detection rules and evidence](docs/screenshots/alerts-current.png)

**Incidents**

![SentinelGuard incidents showing case ownership and investigation status](docs/screenshots/incidents-current.png)

**Reports**

![SentinelGuard reports showing generated exports and report history](docs/screenshots/reports-current.png)

## Workflow

```
mermaid
flowchart LR
    A[Log files or authenticated sender] --> B[Normalize and record parsing errors]
    B --> C[(SQLite WAL)]
    C --> D[Rules and correlation]
    D --> E[Alerts and incident evidence]
    E --> F[Dashboard and reports]
    F --> G[Optional read-only Hermes bridge]
```


- **Investigate** in Event Explorer, Alerts and Incidents. View raw evidence from an event detail page as an analyst or administrator.
- **Monitor** file sources using a single collector worker. Configure paths under Log sources as an administrator.
- **Detect** using 32 versioned YAML predicates plus authentication sequence correlation and local indicator matching.
- **Report** from the Reports page. Choose PDF, CSV or JSON. Incident reports require a case ID.
- **Extend** through opt-in threat intelligence, minimal email/webhook notifications, the read-only MCP bridge, and an offline NetGuard findings adapter.

## Configuration

Set deployment variables in the process environment before starting the CLI or Waitress. See [.env.example](.env.example). A distinct instance directory separates demonstration data from real telemetry. Set the signing key explicitly when operating multiple processes during initial provisioning. Waitress listens on loopback only. Enable secure cookies when serving over HTTPS.

Synthetic data and the complete walkthrough are available in [Demo walkthrough](docs/DEMO_WALKTHROUGH.md). To capture a screenshot, seed a demo instance and open the SOC overview at a desktop viewport. The dashboard uses a locally hosted Lucide sprite, an interactive SVG event timeline and severity bars linked to filtered alerts. Use Ctrl+K to find an accessible workspace page.

## Development and verification

```
python -m pip install -r requirements-dev.txt -r requirements-hermes.txt
python -m pytest -q
python -m ruff check .
python -m bandit -r app integrations
python -m pip_audit -r requirements.txt -r requirements-hermes.txt
python -m scripts.smoke
python -m scripts.benchmark
```


- [Architecture](docs/ARCHITECTURE.md) · [Detection rules](docs/DETECTION_RULES.md) · [API](docs/API_DOCUMENTATION.md)
- [Hermes](docs/HERMES_INTEGRATION.md) · [NetGuard and static analysis](docs/EXTENSIONS.md)
- [Backup and restore](docs/DATABASE_BACKUP_RESTORE.md) · [Threat model](docs/THREAT_MODEL.md)
- [Test report](docs/TEST_REPORT.md) · [Performance](docs/PERFORMANCE_REPORT.md) · [Security assessment](docs/SECURITY_ASSESSMENT.md)

Licensed under the [MIT License](LICENSE).
