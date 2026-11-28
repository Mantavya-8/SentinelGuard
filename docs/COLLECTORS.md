# Collectors and source management

| Format | Coverage |
| --- | --- |
| JSONL | One object per line. ECS-inspired names or common Windows aliases. Firewall telemetry should arrive as JSONL with category firewall, normalized action and addresses. |
| Windows XML | An Event root or Events wrapper around Windows Event elements. DTD and entities are rejected. |
| CSV | Header row and a single physical line per record. Use canonical field names or Windows aliases. |
| Linux | Traditional syslog and ISO-prefixed messages, SSH accepted and failed password records, sudo and Linux account-management markers. |
| Web | Common and combined Apache/Nginx access lines and bracketed warning/error records. |
| Text | One message per line. |

Imports support UTF-8 and strip a leading BOM. Naive timestamps are interpreted as UTC. Traditional syslog receives an inferred year and UTC timezone. Records with missing timestamps use ingestion time. Invalid IPs become empty normalized fields while original values remain in evidence. Windows XML evidence preserves normalized element fields and attributes used by the parser. Keep original EVTX/XML artifacts separately for forensic requirements.

An analyst may upload files using the configured request limit, which defaults to 16 MiB. Set SENTINELGUARD_UPLOAD_MIB to change it. For larger imports, use:

```
python -m flask --app app import-log PATH SOURCE FORMAT
```


An admin can set an absolute local path on Log sources for the text, JSONL, web and Linux formats. Waitress polls every five seconds and processes up to 500 records per source each cycle. Trailing partial lines remain pending. File identity, checkpoint offsets and a short fingerprint detect typical rotation/truncation. The collector assumes one SentinelGuard process per database. An already-rotated file may require manual import if producers replace it between polls.

The Windows collector uses Get-WinEvent for Security, System, Application, PowerShell Operational or Sysmon Operational channels. Sysmon must be installed and enabled for its channel to exist. Windows channel ACLs apply and Security may require Event Log Readers membership or an elevated collector shell. Keep the web app under a standard user account.

Set SENTINELGUARD_SYSLOG_PORT to enable a local UDP receiver on 127.0.0.1. It accepts unauthenticated local datagrams up to 16 KiB. UDP delivery is best effort, so use the authenticated HTTP API for logging that requires sender authorization and delivery acknowledgments.

```
powershell -ExecutionPolicy Bypass -File .\scripts\collect-windows.ps1 -Channel System -Destination .\system-export.jsonl
powershell -ExecutionPolicy Bypass -File .\scripts\collect-windows.ps1 -Evtx C:\Logs\offline.evtx -Destination .\evtx-export.jsonl
```


Omit Destination and set the ingestion token to send bounded batches to localhost. The Windows export script samples the latest records per invocation. File-based checkpointing is available in the application.
