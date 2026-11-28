# Threat model

Trust boundaries include browser sessions, bearer-scoped APIs, files and their content, remote intelligence responses, notification destinations, the host OS and database backups.

| Threat | Control |
| --- | --- |
| Authentication guessing | Scrypt password hashes, source rate limits and account lockouts |
| Browser request forgery | Expiring signed CSRF tokens for session mutations and POST-only logout |
| Unauthorized operations | Server-side role gates and separate scoped bearer tokens |
| Injection through telemetry | Parameterized SQL, escaped HTML, CSV formula protection, no shell execution of records |
| File and XML abuse | Bounded input, no upload-selected filesystem path, DTD rejection and depth limits |
| Regex exhaustion | Bounded input, candidate window, regex size and per-match timeout |
| Evidence disclosure | Loopback bind, role-gated raw downloads, minimal notification metadata and explicit external lookups |
| Agent prompt injection | Structured bounded read-only tools, omitted free-form raw content and human review |

Local administrators and processes that can write the database or read its signing secret are trusted. SQLite evidence and audit records are not cryptographically tamper-evident. File-monitoring paths are privileged admin configuration. Attackers who control a valid ingestion token can submit false telemetry. Multiple organizations sharing one instance are out of scope.
