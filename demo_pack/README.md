# SentinelGuard demo pack

A ~100-record dataset that demonstrates the whole application without the 1.3 GB log archive.

## Generate and load

```powershell
.\.venv\Scripts\python.exe demo_pack\make_demo.py
.\.venv\Scripts\python.exe demo_pack\load_demo.py
```

Open http://127.0.0.1:8083 and sign in as **demo-admin / DemoAdmin123!**.

`load_demo.py` uses a separate instance at `instance/demo_pack`, so your existing database is untouched. Set `SENTINELGUARD_INSTANCE` to load into a different instance, or `SENTINELGUARD_DEMO_PORT` to change the port.
Set `SENTINELGUARD_DEMO_HOST=0.0.0.0` when serving from a container.

## Files (one per source format)

| File | Format | What it demonstrates |
| --- | --- | --- |
| `windows_security_events.jsonl` | JSONL | Repeated Windows logon failures, spray, privileged/night login, log clearing, account/group/task/service/audit changes, encoded PowerShell, script host |
| `linux_syslog.log` | Linux | SSH brute force followed by success, sudo success/failure, account creation |
| `web_server_access.log` | Web | Repeated 401s and 5xxs, SQL injection, script markup, traversal, TRACE method, `/.env` request |
| `firewall_traffic.jsonl` | JSONL | Repeated denies plus traffic to a flagged IP |
| `dns_query_logs.jsonl` | JSONL | Flagged tunneling domain and a normal lookup |
| `email_gateway_events.jsonl` | JSONL | Flagged attachment hash and phishing fields |
| `ids_ips_alerts.jsonl` | JSONL | IDS hits from a flagged address |
| `dlp_events.jsonl` | JSONL | Sensitive-data policy matches |
| `cloud_activity_audit.jsonl` | JSONL | Cloud privilege change from a suspicious IP |
| `vpn_access.jsonl` | JSONL | Impossible-travel events |
| `proxy_access.jsonl` | JSONL | Proxy requests plus one intentionally malformed line |
| `app_sec_audit.jsonl` | JSONL | Application security alerts |

The loader also saves local indicators (`203.0.113.45`, `tunnel.malware.example`, a SHA-256 hash) so the Threat intelligence page and IOC detection are populated.

## Pages covered

- **SOC overview** — metrics, activity buckets, severity, source health
- **Event explorer, Assets, Alerts, Incidents** — correlated login cases with evidence and timeline
- **Notifications** — high-severity alert deliveries
- **Threat intelligence, Coverage, Rules, System health** — indicators, MITRE technique hits, enabled rules, parse-error count
- **Log sources, Parsing errors, Audit trail, User management, Reports** — one source per file, a deliberate parse error, CLI/admin audit records

Timestamps are anchored to 01:00 UTC on the day the pack is generated, so the default 24-hour lookback shows everything and the night-login rule fires. Re-run `make_demo.py` to refresh the dates.

## Verified load results

Loading the pack produced **89 events, 40 alerts, 2 correlated incidents, 3 local indicators, 12 sources, 15 notifications and 1 deliberate parse error**. All 32 built-in detection rules plus the login-correlation and IOC rules fired, covering 13 MITRE ATT&CK techniques.

The dataset is synthetic. No production or real user data is included.

## Loading real samples into the main database

To put real data behind your existing port 8080 app without importing 1.3 GB:

```powershell
.\.venv\Scripts\python.exe scripts\import_sample.py
```

This takes ~2,000 evenly-spread records from each of the 12 unique raw logs in `Logs Files` (the 17 `.zip` files are duplicate copies) using `sample_` source names, so it is identifiable and safe to re-run. It includes a Squid parser for `proxy_access.log`. Verified result: 23,789 added events, 785 alerts, 186 notifications, 24 assets and no parse errors.

`scripts\repair_proxy_import.py` was used once to replace the initial proxy import that had failed on epoch timestamps. The main database has no correlated incidents or local indicators because the real logs do not contain a failure-then-success sequence and no IOCs were configured; use the isolated demo pack on port 8083 to demonstrate those pages.
