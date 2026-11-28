# Synthetic demo walkthrough

Use a distinct instance directory and development server port. The generator creates records locally from synthetic fixtures and uses documentation-range IP addresses.

```
$env:SENTINELGUARD_INSTANCE = Join-Path (Get-Location) 'instance\demo'
$env:SENTINELGUARD_DEMO = '1'
$env:SENTINELGUARD_PORT = '8081'
.\.venv\Scripts\python.exe -m flask --app app create-user demo-admin
.\.venv\Scripts\python.exe -m flask --app app demo
.\.venv\Scripts\python.exe run.py
```


1. Sign in at [port 8081](http://127.0.0.1:8081) as demo-admin.
2. Open Event Explorer. Select one of the synthetic authentication events and inspect its UTC time, username, source IP, action and outcome.
3. Open Alerts. Find Successful login after repeated failures. Review its five failed logins and one successful login.
4. Open Incidents and select the correlated case. Set it to Triage, add a note, and inspect its timeline. Review the observed evidence and validate any inference.
5. Open Reports. Choose Incident investigation, enter the case ID and download the PDF. JSON and CSV are available for downstream use.

The generator reuses its first timestamp until reset so repeat runs deduplicate. In the isolated instance run the demo command with --reset to clear demo telemetry and demo-only alerts. It preserves incident records and analyst notes not tied exclusively to deleted alerts. A fresh instance provides a clean case history.
