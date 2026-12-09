# Progress log

## Current state

- Next session: S2 design system and branding.

## Log

### 2026-12-09 S1: foundation and proof

- Done: Added Dockerfile and Compose seeded demo on port 8080, persistent SQLite volume, Makefile tasks, local pre-commit hooks, coverage badge, and type hints in `app/db.py`, `app/security.py`, and `app/ingest.py`.
- Also started S2: added a self-hosted favicon and accessible light/dark theme toggle persisted in local storage.
- Tests/lint/bandit: `pytest -q` passed (80 tests); targeted Ruff passed; Bandit passed; smoke test passed; local Waitress returned HTTP 200 on `/login`; `docker compose config` passed.
- Benchmark: 100,000 synthetic events completed with a 29.22 ms dashboard query and 1,479 events/second on this Windows 11 environment.
- Unverified or skipped: Docker image build/run was blocked because the Docker daemon is not running; pip-audit was blocked by the package index returning no `reportlab` candidates; GitHub push/CI matrix and screenshot capture were not run.
- Blockers: GitHub push requires explicit remote credentials/authorization.
- Resume from: S2 design system and branding.
