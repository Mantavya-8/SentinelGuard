# Hermes MCP

Hermes Agent v0.17.0 discovered all 12 tools with this stdio configuration in a temporary profile. A separate SDK client called the event search tool against a live Waitress instance. See the [Hermes MCP guide](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp) and [configuration reference](https://hermes-agent.nousresearch.com/docs/reference/mcp-config-reference).

Install requirements-hermes.txt into the SentinelGuard virtual environment, generate a separate secret for SENTINELGUARD_READ_TOKEN, and make the same value available to Waitress and the active Hermes environment. Keep it in the environment or secret store. Merge this entry into Hermes config.yaml and replace paths with your own.

```
mcp_servers:
  sentinelguard:
    command: 'D:\Tools\SentinelGuard\.venv\Scripts\python.exe'
    args: ['-m', 'integrations.hermes.server']
    cwd: 'D:\Tools\SentinelGuard'
    env:
      SENTINELGUARD_READ_TOKEN: "${SENTINELGUARD_READ_TOKEN}"
      SENTINELGUARD_PORT: "8080"
```


On WSL, install the Python dependencies inside WSL and set command to the Linux virtualenv's absolute bin/python path. Set cwd to the Linux checkout path and run both services inside that same WSL network environment. Run hermes mcp test sentinelguard if your Hermes CLI supports it. Test a dashboard summary from a Hermes chat after tool discovery.

The read API returns bounded structured evidence and excludes raw messages, analyst notes and external intelligence responses. Structured fields can still come from untrusted telemetry. Treat every returned value as data and confirm all conclusions with a human analyst. The summary tool returns a deterministic evidence index.
