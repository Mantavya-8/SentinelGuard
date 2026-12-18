# SentinelGuard improvement plan

## Audit context

This plan is based on the repository as inspected on 2026-12-18. SentinelGuard
is a Windows-first, local Flask mini-SIEM: it streams log files or API records
into SQLite, normalizes and deduplicates events, evaluates YAML rules and
correlations, and exposes an authenticated server-rendered investigation UI.
The repository also contains a Docker demo, an optional MCP bridge, collectors,
notifications, and report generation.

The working tree was already dirty before this audit:

- Modified: `.env.example`, `app/__init__.py`, `docs/COLLECTORS.md`
- Untracked: `demo_pack/make_demo.py`, `output/`, `scripts/import_sample.py`,
  `scripts/repair_proxy_import.py`

Those files were not changed by this audit. Any lint findings involving the
uncommitted helper scripts must be reviewed separately from the baseline.

Phase 0 isolation is complete:

- Branch created: `upgrade/sentinelguard-v2`
- Pre-existing work preserved in stash:
  `pre-upgrade existing work 2026-12-18`
- `PLAN.md` remains on the upgrade branch; no source or generated files were
  deleted or reverted.

## Verification baseline

| Check | Result |
| --- | --- |
| `.venv\Scripts\python.exe -m pytest -q` | 80 passed |
| `.venv\Scripts\python.exe -m bandit -r app integrations` | No issues identified; five dynamic SQL sites are explicitly reviewed |
| `.venv\Scripts\python.exe -m pip_audit -r requirements.txt -r requirements-hermes.txt` | No known vulnerabilities |
| `.venv\Scripts\python.exe -m ruff check .` | Fails on 8 E402/I001 findings in the pre-existing untracked helper scripts |
| `.venv\Scripts\python.exe -m pytest -q --cov=app ...` | Cannot run: `pytest-cov` is absent from the environment |
| System `python -m pytest -q` | Cannot collect: Flask-Login is absent from the unrelated interpreter |

The existing tests exercise authentication/RBAC, CSRF, parsers, ingestion,
detection thresholds, correlation, upload escaping, backups, integrations, and
reports. Coverage reporting itself is currently unavailable in the local
environment, and live Windows channels, EVTX input, external providers,
notifications, and interactive MCP behavior remain only partially verified as
described in the existing test report.

## Prioritized work

Items are ordered by impact relative to effort. Each item is intended to be a
small, reviewable change with focused tests and a verification run after it.

### 1. P0 — Make demo/container exposure safe by default

- **Problem:** `docker-compose.yml` publishes the demo on all host interfaces
  and the documented demo uses a fixed credential. This is convenient for a
  local walkthrough but makes accidental network exposure and credential reuse
  easy.
- **Proposed fix:** Bind the compose port to loopback by default, make the
  demo-only credential and “unsafe/demo mode” prominent at startup, and document
  the explicit opt-in needed for LAN exposure. Add a smoke test or configuration
  assertion that production startup does not silently use demo credentials.
- **Files affected:** `docker-compose.yml`, `Dockerfile`, `demo_pack/load_demo.py`,
  `README.md`, `.env.example`, likely `tests/test_sentinel.py`.
- **Risk:** Low to medium. Existing one-command local demo behavior must remain
  intact; container users who intentionally rely on LAN access will need the
  documented override.

### 2. P0 — Establish a reproducible verification environment

- **Problem:** The repository declares `pytest-cov` and quality tools, but the
  available project environment lacks `pytest-cov`; the documented coverage
  command therefore fails. CI also does not run the smoke/benchmark checks, and
  the current uncommitted helper scripts make the repository-wide lint command
  fail.
- **Proposed fix:** Make the documented setup and CI commands use the same
  dependency set, add an explicit coverage threshold/report command, include
  smoke verification in CI, and either fix or deliberately exclude the helper
  scripts after reviewing their ownership. Keep generated demo/output artifacts
  out of lint and release inputs.
- **Files affected:** `requirements-dev.txt`, `pyproject.toml`,
  `.github/workflows/ci.yml`, `Makefile`, `.pre-commit-config.yaml`,
  `scripts/import_sample.py`, `scripts/repair_proxy_import.py`, `.gitignore`,
  `README.md`.
- **Risk:** Medium. A coverage gate or lint scope can expose existing gaps and
  may require deciding whether the uncommitted scripts belong in the project.
  Do not discard those scripts without approval.

### 3. P1 — Add regression coverage for ingestion, migration, and failure recovery

- **Problem:** The core synchronous ingestion path commits in batches, and the
  collector combines file offsets/rotation with database checkpoints. These are
  high-value reliability boundaries, but rollback after an exception, malformed
  persisted rules, cursor recovery, concurrent polling, and migration failure
  behavior are not comprehensively tested.
- **Proposed fix:** Add focused tests for partial-batch retry semantics,
  checkpoint atomicity, truncation/rotation, malformed input at boundaries,
  migration idempotence/newer-schema rejection, and corrupted/invalid rule
  records. Keep tests on temporary databases and avoid modifying the existing
  instance.
- **Files affected:** `tests/test_sentinel.py` or new focused test modules,
  `app/ingest.py`, `app/collectors.py`, `app/db.py`, `app/detection.py` only
  where tests demonstrate a defect.
- **Risk:** Medium. Transaction semantics are externally visible and changes
  could alter how already-imported batches are recovered.

### 4. P1 — Harden configuration and operational error handling

- **Problem:** Several environment values are parsed directly at startup or in
  the collector worker (`MAX_CONTENT_LENGTH`, ports, notification settings).
  Invalid deployment configuration can produce a startup traceback or repeated
  worker errors rather than a clear actionable message. The app also relies on
  filesystem permissions and a generated session key without an explicit
  production configuration check.
- **Proposed fix:** Centralize bounded environment parsing and validation,
  produce actionable configuration errors, validate production secret/cookie/
  trusted-host combinations, and add structured logging for rejected
  configuration and repeated collector failures without logging secrets or
  raw telemetry.
- **Files affected:** `app/__init__.py`, `app/maintenance.py`,
  `app/notifications.py`, `app/collectors.py`, `.env.example`, `SECURITY.md`,
  tests.
- **Risk:** Medium. Existing installations with implicit defaults may need
  migration guidance; do not make remote deployment assumptions without
  preserving the documented loopback mode.

### 5. P1 — Bound and optimize ingestion/detection at scale

- **Problem:** Detection runs each matching rule for each event and may issue
  additional window queries per threshold rule. The benchmark reports throughput
  falling from about 1,445 to 1,300 events/s at 100,000 events, while dashboard
  risk and activity views also perform aggregate/subquery work. This is
  acceptable for the current local demo but is the main scalability hotspot.
- **Proposed fix:** Profile rule/query time separately, verify query plans for
  the existing indexes, avoid repeated rule/cache/database work where safe,
  batch or precompute bounded correlation candidates, and add benchmark
  assertions for regression rather than speculative indexes. Preserve evidence
  correctness and bounded memory.
- **Files affected:** `app/detection.py`, `app/correlation.py`, `app/ingest.py`,
  `app/web.py`, `app/db.py`, `scripts/benchmark.py`, `docs/PERFORMANCE_REPORT.md`,
  performance tests.
- **Risk:** High. Detection ordering, thresholds, duplicate handling, and alert
  evidence are security-sensitive; implement only with before/after fixtures and
  benchmark evidence.

### 6. P1 — Improve API and upload abuse resistance observability

- **Problem:** API and upload limits are present, but responses and audit data do
  not consistently distinguish rejected payloads, rate limits, parse failures,
  and provider failures. This makes incident diagnosis and operational
  monitoring harder, especially when a valid bearer token is abused to submit
  false telemetry.
- **Proposed fix:** Add bounded request/result metadata to audit records, clear
  machine-readable API error responses, explicit per-source/event quotas where
  appropriate, and tests for oversized JSON, event-count limits, malformed
  records, rate-limit behavior, and token scope separation. Never record bearer
  tokens or raw sensitive log content.
- **Files affected:** `app/security.py`, `app/operations.py`, `app/ingest.py`,
  `app/integrations.py`, `tests/test_sentinel.py`, API documentation.
- **Risk:** Medium. Clients may depend on current HTML error bodies or status
  details; preserve status-code compatibility unless a versioned API change is
  approved.

### 7. P2 — Strengthen rule lifecycle and auditability

- **Problem:** Editing a bundled rule stores only the current override, while
  `PROJECT_STATUS.md` explicitly notes that rule history is pending. Analysts
  cannot easily reconstruct which rule definition produced an historical alert.
- **Proposed fix:** Add immutable rule revisions or versioned audit payloads,
  validate loaded database overrides through the same schema as YAML defaults,
  and expose the active revision in rule/alert views and API output. Add
  migration and authorization tests before changing the schema.
- **Files affected:** `app/db.py`, `app/detection.py`, `app/operations.py`,
  `app/web.py`, rule templates, `docs/DETECTION_RULES.md`, tests.
- **Risk:** High. This changes database schema and public evidence semantics;
  obtain explicit approval before implementation.

### 8. P2 — Add automated UI accessibility and responsive regression checks

- **Problem:** The UI already includes useful basics such as a skip link, semantic
  navigation, labels, keyboard shortcuts, CSP, and a mobile menu, but there is
  no automated accessibility or browser regression suite. Focus management,
  dialog announcements, contrast, keyboard navigation, reduced motion, and
  narrow layouts can regress unnoticed.
- **Proposed fix:** Add a small Playwright-based smoke suite for login, navigation,
  dialog/menu keyboard flows, responsive layouts, and representative list/detail
  pages; run an axe/WCAG check where tooling permits; fix only confirmed
  violations and document supported browser assumptions.
- **Files affected:** `instance/ui-qa/` or a new checked-in UI test location,
  `app/templates/base.html`, `app/static/workspace.js`, `app/static/style.css`,
  CI workflow, UI documentation.
- **Risk:** Medium. Browser tooling adds CI cost and may need a policy decision
  about whether the existing instance-only UI harness should become a project
  dependency.

### 9. P2 — Refresh documentation and release hygiene

- **Problem:** Documentation is extensive but several limits and verification
  claims are distributed across README, status, reports, and the upgrade queue.
  Generated local data and the pre-existing working-tree additions make it easy
  to confuse a demo artifact with a release input.
- **Proposed fix:** Consolidate supported commands, environment defaults, demo
  security warnings, verified versus unverified integrations, test prerequisites,
  backup/restore expectations, and artifact ownership. Add a short contributor
  troubleshooting section for the correct `.venv` interpreter and quality
  commands.
- **Files affected:** `README.md`, `CONTRIBUTING.md`, `PROJECT_STATUS.md`,
  `docs/TEST_REPORT.md`, `docs/SECURITY_ASSESSMENT.md`,
  `docs/PERFORMANCE_REPORT.md`, `UPGRADE_QUEUE.md`, `.gitignore`.
- **Risk:** Low. Documentation changes should reflect verified behavior only and
  must not claim live-provider or native Windows validation that was not run.

## Phase 2 — Analyst productivity

These capabilities follow the engineering foundation and are ordered to
maximize analyst time saved while reusing the existing routes, templates, and
SQLite queries:

### 10. P1 — Unified analyst navigation and search

- **Problem:** Ctrl+K currently finds only static workspace pages; analysts must
  manually navigate lists to find events, alerts, hosts, users, IPs, and hashes.
- **Proposed fix:** Extend the command palette with bounded, authenticated
  global search across events, alerts, and entities, with filters and one-click
  pivots to related evidence. Keep search parameterized, paginated, and
  role-aware.
- **Files affected:** `app/web.py`, `app/operations.py`, templates,
  `app/static/workspace.js`, `app/static/style.css`, tests, API/docs if an
  endpoint is needed.
- **Risk:** Medium. Search fields and response shapes become user-facing
  behavior; avoid broad raw-evidence disclosure.

### 11. P1 — Keyboard-driven triage and saved views

- **Problem:** Triage requires repeated pointer/form interactions and there are
  no saved filters or documented keyboard shortcuts.
- **Proposed fix:** Add accessible shortcuts (`j/k`, `a`, `e`, `c`, `n`, `?`),
  visible shortcut help, bulk state actions, saved filters/views, and clear
  focus/status announcements. Reuse existing CSRF/RBAC-protected mutations.
- **Files affected:** `app/templates/base.html`, list/detail templates,
  `app/static/workspace.js`, `app/static/style.css`, `app/operations.py`,
  persistence only after approval, tests, `docs/UI_DESIGN.md`.
- **Risk:** Medium to high. Saved views may require a schema change; ask before
  changing the database.

### 12. P1 — Evidence-first alert detail and live stream

- **Problem:** Alert investigation needs a single analyst view of timeline,
  evidence, related events, MITRE mapping, and the exact rule version/snapshot.
  Live events also lack pause/resume and severity controls.
- **Proposed fix:** Build on existing detail/evidence queries to add the
  timeline, related pivots, rule metadata, and bounded live polling/stream
  controls. Add pause/resume, severity filters, and a printable incident
  report plus CSV/JSON export where not already available.
- **Files affected:** `app/web.py`, `app/operations.py`, detail/list/dashboard
  templates, `app/static/workspace.js`, tests, docs.
- **Risk:** Medium. Polling must remain bounded and must not bypass analyst
  authorization or expose raw event content to viewers.

## Phase 3 — UI/UX redesign

### 13. P1 — Tokenized terminal design system

- **Problem:** The current UI is functional and responsive, but it does not yet
  provide the requested cohesive hacker/terminal identity or documented
  retheming surface.
- **Proposed fix:** Define CSS variables and documented components for a
  near-black terminal palette with neon green/cyan accents and amber/red
  severity states; use locally bundled monospace typography only, with clean
  prose typography. Add `docs/UI_DESIGN.md` covering spacing, buttons, tables,
  badges, cards, modals, toasts, and data density.
- **Files affected:** `app/static/style.css`, local static font assets only if
  already available or explicitly approved, templates, `docs/UI_DESIGN.md`,
  README screenshots/docs.
- **Risk:** Medium. New font assets increase repository size and licensing
  obligations; do not add a dependency or external CDN without approval.

### 14. P2 — Subtle, accessible motion and effects

- **Problem:** The UI lacks purposeful motion feedback, but heavy effects could
  reduce performance, distract analysts, or harm users sensitive to motion.
- **Proposed fix:** Add toggleable CRT scanlines/glow, login boot/typewriter
  treatment, low-CPU matrix canvas, count-up/dashboard transitions, live ticker
  pulses, alert arrival feedback, skeleton states, page transitions, and
  restrained nav hover effects. Respect `prefers-reduced-motion`, pause when
  hidden, and provide an “effects off” switch alongside hacker-dark,
  plain-dark, and light themes.
- **Files affected:** `app/static/workspace.js`, `app/static/style.css`,
  login/dashboard/base templates, tests/UI screenshots, `docs/UI_DESIGN.md`.
- **Risk:** Medium. Canvas and animation work must preserve the CSP (no inline
  scripts), stay near 60fps, and never obscure alert severity or keyboard
  focus.

### 15. P1 — UI accessibility and responsive quality gate

- **Problem:** Existing accessibility basics must not regress during the visual
  redesign, especially focus management, contrast, dialog behavior, mobile
  navigation, and dense tables.
- **Proposed fix:** Add browser checks for desktop/mobile layouts, keyboard
  flows, focus restoration, reduced motion, contrast/WCAG AA expectations, and
  representative analyst workflows. Capture Playwright screenshots after each
  phase for review.
- **Files affected:** UI test harness/CI, templates, static assets,
  `docs/UI_DESIGN.md`, README.
- **Risk:** Medium. Browser dependencies and CI runtime need to remain
  maintainable; prefer the existing local Playwright harness before adding
  packages.

## Delivery rules

- Phase 0 is complete; wait for approval of this plan before Phase 1.
- Phase 1 has one commit per numbered item. Run the project `.venv` pytest,
  Ruff, Bandit, and coverage commands after each item; record unavailable
  checks rather than claiming success.
- At the end of each phase, summarize changes, skipped work, risks, and next
  steps; update README/docs and capture UI screenshots where applicable.
- Preserve CSP, CSRF, RBAC, authentication, escaping, loopback safety, and the
  current 80-test baseline.
- Ask before database schema changes, public API behavior changes, adding
  dependencies, deleting files, or broad rewrites.

## Explicitly deferred

- Unrelated S4–S13 roadmap features remain deferred unless they directly
  support the approved analyst workflow or engineering foundation.
- Database schema changes and public API behavior changes require approval
  before implementation.
- Deleting or reverting the existing untracked/generated files is out of scope
  without explicit approval.
