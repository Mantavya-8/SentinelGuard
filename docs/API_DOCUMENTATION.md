# HTTP API

All routes listen on the same local port. For use across machines, deploy a trusted TLS reverse proxy and restrict access to authorized senders.

## Write scope

POST /api/v1/ingest accepts JSON with source and events keys. Set Authorization to Bearer followed by SENTINELGUARD_INGEST_TOKEN. An example body is:

```
{"source":"linux-auth","events":[{"ts":"2025-01-01T12:00:00Z","host":"lab","category":"auth","action":"login","outcome":"failure","src_ip":"192.0.2.8"}]}
```


Payloads are limited to 1 MiB, 500 entries, and approximately 64 KiB per record. The response includes accepted, duplicates and errors. Ingest sender retries should reuse the same event record and source.

## Read scope

GET /api/v1/read/{resource} uses a separate SENTINELGUARD_READ_TOKEN. Resources include dashboard, events, alerts, alert, incidents, incident, timeline, asset, rule, mitre, summary and intel. Pass id for individual records, value for exact event filtering or indicator/rule lookups, and limit up to 100. Responses include evidence IDs where applicable and deliberately omit free-form raw evidence from the agent interface.

Unconfigured or invalid credentials return 401. Authorized scopes use a 60-request fixed-minute limit per client address. The token grants the entire respective scope and should be stored as a secret. HTTP errors use standard status codes. Log contents should never be evaluated as instructions.
