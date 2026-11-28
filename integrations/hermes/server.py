"""Read-only MCP bridge over the SentinelGuard localhost API."""
import os

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("SentinelGuard")


def read(resource, *, item=None, value="", limit=25):
    if not 1 <= limit <= 100 or len(value) > 253 or (item is not None and not 1 <= item < 2**63):
        raise ValueError("Tool arguments outside allowed range")
    token = os.environ.get("SENTINELGUARD_READ_TOKEN", "")
    if len(token) < 32:
        raise ValueError("Configure SENTINELGUARD_READ_TOKEN in the server and Hermes")
    port = int(os.getenv("SENTINELGUARD_PORT", "8080"))
    try:
        with requests.get(f"http://127.0.0.1:{port}/api/v1/read/{resource}",
                          headers={"Authorization": "Bearer " + token},
                          params={"id": item, "value": value, "limit": limit},
                          timeout=(2, 8), allow_redirects=False, stream=True) as response:
            response.raise_for_status()
            payload = response.raw.read(128 * 1024 + 1, decode_content=True)
        if len(payload) > 128 * 1024:
            raise ValueError("Response limit exceeded")
        import json
        return json.loads(payload)
    except requests.RequestException as error:
        raise ValueError("Read API unavailable or request unauthorized") from error


@mcp.tool()
def sentinelguard_get_dashboard_summary() -> dict:
    return read("dashboard")


@mcp.tool()
def sentinelguard_search_events(indicator: str = "", limit: int = 25) -> dict:
    """Find structured evidence by exact hostname or source IP."""
    return read("events", value=indicator, limit=limit)


@mcp.tool()
def sentinelguard_list_alerts(limit: int = 25) -> dict:
    return read("alerts", limit=limit)


@mcp.tool()
def sentinelguard_get_alert_details(alert_id: int) -> dict:
    return read("alert", item=alert_id)


@mcp.tool()
def sentinelguard_list_incidents(limit: int = 25) -> dict:
    return read("incidents", limit=limit)


@mcp.tool()
def sentinelguard_get_incident_details(incident_id: int) -> dict:
    return read("incident", item=incident_id)


@mcp.tool()
def sentinelguard_get_incident_timeline(incident_id: int) -> dict:
    return read("timeline", item=incident_id)


@mcp.tool()
def sentinelguard_get_asset_risk(asset_id: int) -> dict:
    return read("asset", item=asset_id)


@mcp.tool()
def sentinelguard_get_detection_rule(rule_id: str) -> dict:
    return read("rule", value=rule_id)


@mcp.tool()
def sentinelguard_get_mitre_mapping() -> dict:
    return read("mitre")


@mcp.tool()
def sentinelguard_generate_incident_summary(incident_id: int) -> dict:
    """Return a deterministic evidence index for human review."""
    return read("summary", item=incident_id)


@mcp.tool()
def sentinelguard_get_threat_intelligence(indicator: str) -> dict:
    """Check local IOC membership."""
    return read("intel", value=indicator)


if __name__ == "__main__":
    mcp.run()
