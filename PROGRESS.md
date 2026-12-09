# Progress log

## Current state

- Next session: S4 ATT&CK matrix heatmap.

## Log

### 2026-12-09 S1: foundation and proof

- Done: Added Dockerfile and Compose seeded demo on port 8080, persistent SQLite volume, Makefile tasks, local pre-commit hooks, coverage badge, and type hints in `app/db.py`, `app/security.py`, and `app/ingest.py`.
- S2 done: added a self-hosted favicon, accessible light/dark theme toggle persisted in local storage, contrast fixes, and responsive screenshots.
- S3 done: added metric sparklines, severity donut, asset risk gauges, live telemetry ticker, top attacker panel, and optimized dashboard aggregation queries.
- Tests/lint/bandit: `pytest -q` passed (80 tests); targeted Ruff passed; Bandit passed; smoke test passed; local Waitress returned HTTP 200 on `/login`; browser console had no errors; Lighthouse scored 100/100/100; `docker compose config` passed.
- Screenshots: `docs/screenshots/dashboard-1440.png`, `dashboard-768.png`, and `dashboard-390.png`.
- Benchmark: 100,000 synthetic events completed with an 84.55 ms dashboard query and 1,409 events/second on this Windows 11 environment.
- Unverified or skipped: Docker image build/run was blocked because the Docker daemon is not running; pip-audit was blocked by the package index returning no `reportlab` candidates; GitHub push/CI matrix and screenshot capture were not run.
- Blockers: GitHub push requires explicit remote credentials/authorization.
- Resume from: S2 design system and branding.
