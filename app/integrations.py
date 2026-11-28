import ipaddress
import json
import os
import re
import time
from datetime import UTC, datetime

import requests
from flask import Blueprint, abort, jsonify, render_template, request

from .db import db
from .detection import rules
from .security import api_authorize, audit, require
from .web import TECHNIQUES, asset_risk, dashboard_data, message

integrations = Blueprint("integrations", __name__)
CVE = re.compile(r"CVE-\d{4}-\d{4,12}")
HASH = re.compile(r"[a-f0-9]{64}")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def indicator(value):
    value = value.strip().lower()
    if len(value) > 253:
        raise ValueError("Indicator is too long")
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        if HASH.fullmatch(value):
            return "hash", value
        if DOMAIN.fullmatch(value):
            return "domain", value
        if CVE.fullmatch(value.upper()):
            return "cve", value.upper()
        raise ValueError("Enter an IP, domain, SHA-256 hash or CVE ID") from None


def lookup(conn, provider, kind, value):
    if kind == "ip" and not ipaddress.ip_address(value).is_global:
        raise ValueError("External lookups require globally routable IP addresses")
    if kind == "domain" and value.endswith((".test", ".local", ".internal", ".localhost", ".invalid", ".example")):
        raise ValueError("Reserved domains are restricted to local intelligence")
    headers = {}
    params = {}
    if provider == "abuseipdb" and kind == "ip":
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": os.getenv("SENTINELGUARD_ABUSEIPDB_KEY", ""), "Accept": "application/json"}
        params = {"ipAddress": value, "maxAgeInDays": 90}
        if not headers["Key"]:
            raise ValueError("AbuseIPDB is disabled")
    elif provider == "virustotal" and kind in {"ip", "hash", "domain"}:
        section = {"ip": "ip_addresses", "hash": "files", "domain": "domains"}[kind]
        url = f"https://www.virustotal.com/api/v3/{section}/{value}"
        headers = {"x-apikey": os.getenv("SENTINELGUARD_VIRUSTOTAL_KEY", "")}
        if not headers["x-apikey"]:
            raise ValueError("VirusTotal is disabled")
    elif provider == "nvd" and kind == "cve" and os.getenv("SENTINELGUARD_NVD_ENABLED") == "1":
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {"cveId": value}
        if os.getenv("SENTINELGUARD_NVD_KEY"):
            headers = {"apiKey": os.environ["SENTINELGUARD_NVD_KEY"]}
    else:
        raise ValueError("Provider is disabled or does not support this indicator")
    now = int(time.time())
    cached = conn.execute("SELECT response FROM intel_cache WHERE provider=? AND value=? AND fetched>?",
                          (provider, value, now-86400)).fetchone()
    if cached:
        return json.loads(cached["response"]), True
    payload = bytearray()
    try:
        with requests.get(url, params=params, headers=headers, timeout=(3, 4), stream=True,
                          allow_redirects=False) as response:
            if response.status_code == 429:
                raise ValueError("Provider rate limit reached. Try later.")
            if response.status_code != 200:
                raise ValueError(f"Provider returned HTTP {response.status_code}")
            started = time.monotonic()
            for part in response.iter_content(8192):
                payload.extend(part)
                if len(payload) > 256 * 1024 or time.monotonic() - started > 8:
                    raise ValueError("Provider response exceeded limits")
        content = json.loads(payload)
        if provider == "abuseipdb":
            result = {"confidence": content["data"]["abuseConfidenceScore"],
                      "reports": content["data"]["totalReports"]}
        elif provider == "virustotal":
            result = {"analysis_stats": content["data"]["attributes"]["last_analysis_stats"]}
        else:
            entries = content["vulnerabilities"]
            result = {"descriptions": entries[0]["cve"]["descriptions"][:4]} if entries else {}
    except (requests.RequestException, KeyError, TypeError, RecursionError) as error:
        raise ValueError("Provider response unavailable or invalid") from error
    with conn:
        conn.execute("INSERT OR REPLACE INTO intel_cache VALUES(?,?,?,?)",
                     (provider, value, now, json.dumps(result)))
    return result, False


@integrations.post("/intelligence")
@require("analyst")
def intel():
    provider = request.form.get("provider", "")
    try:
        kind, value = indicator(request.form.get("indicator", ""))
        if provider == "local":
            row = db().execute("SELECT * FROM iocs WHERE value=?", (value,)).fetchone()
            return jsonify(indicator=value, match=dict(row) if row else None)
        if request.form.get("external") != "1":
            raise ValueError("Confirm external lookup for this indicator")
        with db():
            audit("external_lookup", provider)
        result, cached = lookup(db(), provider, kind, value)
    except ValueError as error:
        abort(400, str(error)[:220])
    return jsonify(provider=provider, value=value, cached=cached, result=result)


@integrations.post("/intelligence/ioc")
@require("admin")
def add_ioc():
    try:
        kind, value = indicator(request.form.get("indicator", ""))
        if kind == "cve":
            raise ValueError("Use NetGuard to associate CVEs with assets")
    except ValueError as error:
        abort(400, str(error))
    with db():
        db().execute("INSERT OR REPLACE INTO iocs VALUES(?,?,?)",
                     (value, kind, request.form.get("description", "")[:500]))
        audit("ioc_update", kind)
    return message("Indicator saved", "web.listing", page="intelligence")


def netguard_import(conn, body, scan_time=""):
    if isinstance(body, dict):
        scan_time = scan_time or body.get("generated_at", "")
        body = body.get("findings")
    if not isinstance(body, list) or not 1 <= len(body) <= 500:
        raise ValueError("Expected a list of 1–500 findings")
    count = 0
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        for row in body:
            if isinstance(row, dict) and "host" in row and "hostname" not in row:
                reported = row.get("created_at") or scan_time
                if isinstance(reported, str) and not scan_time and re.fullmatch(
                    r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?", reported
                ):
                    reported = reported.replace(" ", "T", 1) + "Z"
                port = row.get("port")
                proto = row.get("protocol") or "tcp"
                service = row.get("service") or ""
                if type(port) is int and 0 < port <= 65535:
                    service = f"{service} {port}/{proto}".strip()
                row = {"hostname": row["host"], "cve": row.get("cve_id") or "",
                       "cvss": row.get("cvss"), "scanned": scan_time or reported, "service": service,
                       "title": row.get("title") or "", "remediation": row.get("recommendation") or ""}
            if not isinstance(row, dict) or not {"hostname", "cve", "cvss", "scanned"} <= row.keys():
                raise ValueError("Each finding needs hostname, cve, cvss and scanned")
            host, cve, cvss, scanned = (row[key] for key in ("hostname", "cve", "cvss", "scanned"))
            service, remediation, title = row.get("service", ""), row.get("remediation", ""), row.get("title", "")
            if not all(isinstance(item, str) for item in (host, cve, scanned, service, remediation, title)):
                raise ValueError("Invalid finding fields")
            host = host.strip().lower()
            if (not host or len(host) > 255 or (cve and not CVE.fullmatch(cve))
                    or (not cve and not title) or (cvss is not None and (
                        type(cvss) not in (int, float) or not 0 <= cvss <= 10))):
                raise ValueError("Invalid hostname, CVE or CVSS")
            stamp = datetime.fromisoformat(scanned.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError("Scan timestamp must include a timezone")
            try:
                asset_ip = str(ipaddress.ip_address(host))
            except ValueError:
                asset_ip = None
            candidate = conn.execute(
                "SELECT id FROM assets WHERE hostname=? OR ip=? ORDER BY hostname=? DESC,id LIMIT 2",
                (host, asset_ip, host)).fetchall()
            if candidate and (len(candidate) == 1 or conn.execute(
                "SELECT 1 FROM assets WHERE id=? AND hostname=?", (candidate[0]["id"], host)
            ).fetchone()):
                asset = candidate[0]["id"]
            elif candidate:
                raise ValueError("Multiple assets share the finding IP. Normalize the hostname before importing")
            else:
                asset = conn.execute("INSERT INTO assets(hostname,ip) VALUES(?,?)", (host, asset_ip)).lastrowid
            conn.execute(
                """INSERT INTO findings(asset_id,cve,cvss,scanned,service,remediation,title) VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(asset_id,cve,scanned,service,title) DO UPDATE
                   SET cvss=excluded.cvss,remediation=excluded.remediation""",
                (asset, cve, cvss, stamp.astimezone(UTC).isoformat(), service[:120], remediation[:2000], title[:250]))
            count += 1
    return count


@integrations.route("/netguard", methods=["GET", "POST"])
@require("admin")
def netguard():
    if request.method == "GET":
        return render_template("netguard.html")
    try:
        count = netguard_import(db(), json.loads(request.form.get("findings", "")),
                                request.form.get("scan_time", ""))
    except (ValueError, RecursionError) as error:
        abort(400, str(error)[:200])
    with db():
        audit("netguard_import", count)
    return message(f"Processed {count} findings", "web.listing", page="assets")


READ_QUERIES = {
    "events": ("SELECT id,ts,host,src_ip,dst_ip,action,outcome,event_code FROM events "
               "WHERE (?='' OR host=? OR src_ip=?) ORDER BY ts DESC LIMIT ?"),
    "alerts": ("SELECT id,title,rule,severity,confidence,status,incident_id FROM alerts ORDER BY id DESC LIMIT ?"),
    "incidents": "SELECT id,severity,confidence,status,created,closed FROM incidents ORDER BY id DESC LIMIT ?",
}
DETAIL_QUERIES = {
    "alert": "SELECT id,rule,severity,confidence,status,first_seen,last_seen,incident_id FROM alerts WHERE id=?",
    "incident": "SELECT id,severity,confidence,status,created,closed FROM incidents WHERE id=?",
    "timeline": "SELECT id,ts,alert_id FROM timeline WHERE incident_id=? ORDER BY ts,id LIMIT 100",
    "asset": "SELECT id,criticality,enabled FROM assets WHERE id=?",
    "summary": "SELECT id,status,severity,confidence FROM incidents WHERE id=?",
}


@integrations.get("/api/v1/read/<resource>")
def read(resource):
    api_authorize("READ")
    conn = db()
    limit = max(1, min(100, request.args.get("limit", 25, type=int)))
    item = request.args.get("id", 0, type=int)
    value = request.args.get("value", "")[:253]
    if not 0 <= item <= 2**63 - 1:
        abort(400)
    if resource == "dashboard":
        data = dashboard_data(conn, 24)
        result = {k: v for k, v in data.items() if k not in {"recent_alerts", "recent_incidents"}}
    elif resource in READ_QUERIES:
        args = (value, value, value, limit) if resource == "events" else (limit,)
        result = [dict(row) for row in conn.execute(READ_QUERIES[resource], args)]
        if resource == "alerts":
            for row in result:
                row.pop("title", None)
    elif resource in DETAIL_QUERIES:
        rows = [dict(row) for row in conn.execute(DETAIL_QUERIES[resource], (item,))]
        if not rows and resource != "timeline":
            abort(404)
        result = rows if resource == "timeline" else rows[0]
        if resource == "asset":
            result["risk"] = asset_risk(conn, item)
        if resource == "alert":
            result["event_ids"] = [row[0] for row in conn.execute(
                "SELECT event_id FROM evidence WHERE alert_id=? ORDER BY event_id LIMIT 100", (item,))]
        if resource in {"incident", "summary"}:
            result["alert_ids"] = [row[0] for row in conn.execute(
                "SELECT id FROM alerts WHERE incident_id=? ORDER BY id LIMIT 100", (item,))]
            if resource == "summary":
                result["summary"] = "Analyst verification required. Review the referenced alerts and timeline."
    elif resource == "rule":
        rule = rules(conn, False).get(value)
        if not rule:
            abort(404)
        result = {k: rule[k] for k in ("id", "severity", "confidence", "version", "technique", "threshold")}
    elif resource == "mitre":
        result = TECHNIQUES
    elif resource == "intel":
        try:
            _, value = indicator(value)
        except ValueError:
            abort(400)
        result = {"matched": conn.execute("SELECT 1 FROM iocs WHERE value=?", (value,)).fetchone() is not None}
    else:
        abort(404)
    with conn:
        audit("api_read", resource, "read-token")
    return jsonify(result=result, provenance="Untrusted telemetry and configuration; verify evidence before acting.")
