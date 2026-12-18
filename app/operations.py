import csv
import io
import json
import re
import time
from html import escape

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from werkzeug.security import generate_password_hash

from .db import db
from .detection import SEVERITIES, matches, rules, validate
from .ingest import import_file, ingest, remote_records
from .parsers import FORMATS, ip, normalize
from .security import api_authorize, audit, require
from .web import (
    ALERT_STATES,
    CASE_STATES,
    TABLES,
    dashboard_data,
    json_form,
    message,
    period,
)

operations = Blueprint("ops", __name__)
VIEW_FILTERS = ("q", "sort", "hours", "severity", "status")
REPORTS = ("Daily SOC summary", "Weekly security summary", "Incident investigation",
           "Threat detection", "Asset risk", "ATT&CK coverage", "Executive summary", "Technical analyst")
PLAYBOOKS = {
    "authentication": "Review authentication and MFA logs, confirm user activity, and assess session revocation.",
    "PowerShell": "Preserve script-block and process evidence. Verify the script owner and review endpoint activity.",
    "indicator": "Confirm indicator provenance and check asset and network evidence before containment.",
    "web": "Preserve requests and application logs. Review application responses and ask the owner to validate impact.",
    "privilege": "Preserve privilege-change and process records. Verify the authorization and review related activity.",
}


def form(name, length=200):
    return request.form.get(name, "").strip()[:length]


def identifier():
    item = request.form.get("id", 0, type=int)
    if not 0 <= item < 2**63:
        abort(400, "ID is outside supported range")
    return item


def bad(error):
    abort(400, str(error)[:250])


def valid_source(name, kind):
    return (bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", name)) and kind in FORMATS
            and not name.lower().startswith("synthetic:"))


def view_filters(raw):
    if not isinstance(raw, dict):
        raise ValueError("Filters must be an object")
    filters = {key: str(raw.get(key, "")).strip()[:150] for key in VIEW_FILTERS}
    if filters["sort"] not in {"", "newest", "oldest"}:
        raise ValueError("Invalid sort filter")
    if filters["hours"] not in {"", "1", "24", "168", "720", "8760"}:
        raise ValueError("Invalid lookback filter")
    if filters["severity"] not in {"", "low", "medium", "high", "critical"}:
        raise ValueError("Invalid severity filter")
    return filters


@operations.post("/views")
@require("analyst")
def save_view():
    name, page = form("name", 80), form("page")
    if not name or page not in TABLES or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}", name):
        abort(400, "Invalid saved view name or page")
    try:
        filters = view_filters(json.loads(request.form.get("filters", "{}")))
    except (ValueError, RecursionError) as error:
        bad(error)
    now = int(time.time())
    with db():
        db().execute(
            """INSERT INTO saved_views(user_id,name,page,filters,created,updated) VALUES(?,?,?,?,?,?)
               ON CONFLICT(user_id,name) DO UPDATE SET page=excluded.page,filters=excluded.filters,
               updated=excluded.updated""",
            (g.user["id"], name, page, json.dumps(filters, sort_keys=True), now, now),
        )
        audit("view_save", name)
    return message("Saved view updated", "web.listing", page=page, **filters)


@operations.post("/views/delete")
@require("analyst")
def delete_view():
    view_id = identifier()
    with db():
        deleted = db().execute("DELETE FROM saved_views WHERE id=? AND user_id=?",
                               (view_id, g.user["id"])).rowcount
        if not deleted:
            abort(404)
        audit("view_delete", view_id)
    return message("Saved view deleted", "web.listing", page="events")


@operations.get("/view/<int:view_id>")
@require()
def apply_view(view_id):
    row = db().execute("SELECT page,filters FROM saved_views WHERE id=? AND user_id=?",
                       (view_id, g.user["id"])).fetchone()
    if row is None:
        abort(404)
    try:
        filters = view_filters(json.loads(row["filters"]))
    except (ValueError, RecursionError):
        abort(404)
    return redirect(url_for("web.listing", page=row["page"], **filters))


@operations.route("/upload", methods=["GET", "POST"])
@require("analyst")
def upload():
    if request.method == "POST":
        file = request.files.get("log")
        name, kind = form("name", 80), form("kind")
        if not file or not valid_source(name, kind):
            with db():
                audit("upload_rejected", "invalid source or format")
            abort(400, "Select a file and a valid source name and format")
        try:
            result = import_file(db(), file.stream, name, kind)
        except ValueError as error:
            with db():
                audit("upload_rejected", "ingestion validation failed")
            bad(error)
        with db():
            audit("upload", f"{name} {result}")
        return message(str(result), "web.listing", page="events")
    return render_template("upload.html", formats=FORMATS,
                           max_mib=f"{current_app.config['MAX_CONTENT_LENGTH'] / (1024 * 1024):g}")


@operations.post("/api/v1/ingest")
def remote_ingest():
    api_authorize("INGEST")
    if request.content_length is None or request.content_length > 1024 * 1024:
        abort(413)
    try:
        body = request.get_json()
    except RecursionError:
        abort(400)
    if (not isinstance(body, dict) or not isinstance(body.get("source"), str)
            or not isinstance(body.get("events"), list) or not 1 <= len(body["events"]) <= 500):
        abort(400, "Expected source and 1–500 events")
    name = "remote:" + body["source"]
    if not valid_source(name, "jsonl"):
        abort(400, "Invalid source")
    try:
        result = ingest(db(), name, "jsonl", remote_records(body["events"]))
    except ValueError as error:
        bad(error)
    with db():
        audit("api_ingest", f"{name} {result}", "ingestion-token")
    return jsonify(result)


@operations.post("/manage/<kind>")
@require("admin")
def manage(kind):
    conn = db()
    if kind == "sources":
        from .collectors import MONITOR_FORMATS
        name, fmt, path = form("name", 80), form("kind"), form("path", 1024)
        if not valid_source(name, fmt) or (path and fmt not in MONITOR_FORMATS):
            abort(400, "Invalid source configuration")
        from pathlib import Path
        if path and (not Path(path).is_absolute() or path.startswith(("\\\\", "//"))):
            abort(400, "Use an absolute local path")
        with conn:
            conn.execute(
                """INSERT INTO sources(name,kind,path,enabled) VALUES(?,?,?,?)
                   ON CONFLICT(name) DO UPDATE SET kind=excluded.kind,path=excluded.path,enabled=excluded.enabled,
                   cursor=CASE WHEN sources.path IS excluded.path AND sources.kind=excluded.kind THEN cursor END""",
                (name, fmt, path or None, int(form("enabled") == "1")))
            audit("source_update", name)
    elif kind == "users":
        name, role, password = form("name", 80).lower(), form("role"), request.form.get("password", "")
        if not re.fullmatch(r"[a-z0-9_.-]{1,80}", name) or role not in ("viewer", "analyst", "admin"):
            abort(400, "Invalid user name or role")
        if not 12 <= len(password) <= 512:
            abort(400, "Password must contain 12–512 characters")
        updated_password = generate_password_hash(password)
        with conn:
            if name == g.user["name"] and role != "admin":
                abort(400, "You cannot remove your own administrator role")
            conn.execute(
                """INSERT INTO users(name,role,password) VALUES(?,?,?)
                   ON CONFLICT(name) DO UPDATE SET role=excluded.role,password=excluded.password,
                   locked_until=0,failures=0""", (name, role, updated_password))
            audit("user_update", name)
    else:
        abort(404)
    return message("Saved", "web.listing", page=kind)


@operations.post("/rule/<rule_id>")
@require("admin")
def rule_action(rule_id):
    conn = db()
    existing = rules(conn, False).get(rule_id)
    if not existing:
        abort(404)
    action = form("action")
    new = None
    if action in {"save", "test"}:
        candidate = json_form("body")
        try:
            new = validate(candidate)
            if new["id"] != rule_id:
                raise ValueError("Rule ID cannot change")
        except (ValueError, TypeError) as error:
            bad(error)
    if action == "test":
        try:
            record = json_form("sample")
            event = normalize(record, json.dumps(record))
        except (ValueError, OverflowError, RecursionError, OSError) as error:
            bad(error)
        return jsonify(predicate_match=matches(new, event, record), threshold=new["threshold"])
    if action not in {"save", "enable", "disable"}:
        abort(400)
    with conn:
        if action == "save":
            if new["version"] <= existing["version"]:
                abort(400, "Increment the rule version before saving")
            enabled = rule_id in rules(conn)
            conn.execute(
                "INSERT INTO rules VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                (rule_id, int(enabled), json.dumps(new)))
        else:
            conn.execute(
                "INSERT INTO rules(id,enabled) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled",
                (rule_id, int(action == "enable")))
        audit("rule_" + action, rule_id)
    return message("Rule updated", "web.rule_list")


@operations.post("/case/<kind>")
@require("analyst")
def case_action(kind):
    if kind not in {"alerts", "incidents"}:
        abort(404)
    now = int(time.time())
    item = identifier()
    conn = db()
    status, note, analyst = form("status"), form("note", 3000), form("analyst")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        # The table is selected from the fixed allowlist above.
        row = conn.execute(f"SELECT * FROM {kind} WHERE id=?", (item,)).fetchone()  # nosec B608
        if not row:
            abort(404)
        if analyst and not conn.execute("SELECT 1 FROM users WHERE name=? AND role!='viewer'",
                                        (analyst,)).fetchone():
            abort(400, "Assigned analyst must be an analyst or administrator")
        incident_id = item if kind == "incidents" else row["incident_id"]
        alert_id = item if kind == "alerts" else None
        allowed = ALERT_STATES if alert_id else CASE_STATES
        if status not in allowed:
            abort(400, "Invalid status")
        if alert_id:
            suppress_until = row["suppressed_until"]
            if form("suppress"):
                suppress = request.form.get("suppress", -1, type=int)
                if not 0 <= suppress <= 168:
                    abort(400, "Invalid suppression interval")
                suppress_until = now + suppress * 3600 if suppress else 0
            conn.execute("UPDATE alerts SET status=?,analyst=?,suppressed_until=? WHERE id=?",
                         (status, analyst, suppress_until, item))
            if form("action") == "create":
                if incident_id:
                    abort(409, "This alert already belongs to an incident")
                playbook = PLAYBOOKS.get(form("playbook"), "Validate the evidence and review related telemetry.")
                incident_id = conn.execute(
                    """INSERT INTO incidents(title,severity,confidence,description,remediation,created,analyst)
                       VALUES(?,?,?,?,?,?,?)""", (row["title"], row["severity"], row["confidence"],
                                                  "Created from an analyst-selected alert.", playbook, now,
                                                  analyst)).lastrowid
                conn.execute("UPDATE alerts SET incident_id=? WHERE id=?", (incident_id, item))
            if form("action") == "link":
                target = request.form.get("target", 0, type=int)
                if incident_id or not 0 < target < 2**63:
                    abort(400, "This action requires an unlinked alert and an incident ID")
                case = conn.execute("SELECT * FROM incidents WHERE id=? AND status!='Closed'", (target,)).fetchone()
                if not case:
                    abort(404, "Open incident was not found")
                incident_id = target
                conn.execute("UPDATE alerts SET incident_id=? WHERE id=?", (incident_id, item))
                if SEVERITIES.index(row["severity"]) > SEVERITIES.index(case["severity"]):
                    conn.execute("UPDATE incidents SET severity=?,confidence=max(confidence,?) WHERE id=?",
                                 (row["severity"], row["confidence"], incident_id))
        else:
            resolution = form("resolution", 3000)
            if status == "Closed" and not resolution:
                abort(400, "A resolution summary is required to close the case")
            conn.execute("UPDATE incidents SET status=?,analyst=?,resolution=?,closed=? WHERE id=?",
                         (status, analyst, resolution, now if status == "Closed" else None, item))
        conn.execute("INSERT INTO timeline(incident_id,alert_id,ts,actor,note) VALUES(?,?,?,?,?)",
                     (incident_id, alert_id, now, g.user["name"], f"{row['status']} → {status}. {note}"))
        audit("case_update", f"{kind}:{item} {status}")
    return message("Saved", "web.detail", kind=kind, item=item)


@operations.get("/events/<int:item>/evidence")
@require("analyst")
def raw_evidence(item):
    if not 0 < item < 2**63:
        abort(404)
    row = db().execute("SELECT raw FROM events WHERE id=?", (item,)).fetchone()
    if row is None:
        abort(404)
    with db():
        audit("evidence_download", item)
    return send_file(io.BytesIO(row["raw"].encode()), download_name=f"event-{item}.txt",
                     mimetype="text/plain", as_attachment=True)


@operations.post("/alerts/bulk")
@require("analyst")
def bulk_alerts():
    ids = form("ids", 1000).replace(",", " ").split()
    status = form("status")
    if not 1 <= len(ids) <= 50 or status not in ALERT_STATES or any(
        not re.fullmatch(r"[1-9][0-9]{0,17}", item) for item in ids
    ):
        abort(400, "Enter 1–50 alert IDs and a valid status")
    conn = db()
    now = int(time.time())
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        for item in set(map(int, ids)):
            row = conn.execute("SELECT status,incident_id FROM alerts WHERE id=?", (item,)).fetchone()
            if not row:
                abort(404, f"Alert {item} was not found")
            conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, item))
            conn.execute("INSERT INTO timeline(incident_id,alert_id,ts,actor,note) VALUES(?,?,?,?,?)",
                         (row["incident_id"], item, now, g.user["name"], f"{row['status']} → {status}. Bulk update."))
        audit("bulk_alert_update", f"{status}: {' '.join(ids)}")
    return message("Alerts updated", "web.listing", page="alerts")


@operations.post("/assets")
@require("admin")
def asset():
    hostname = form("hostname", 255).lower()
    criticality = request.form.get("criticality", 1, type=int)
    address = form("ip")
    if not hostname or not 1 <= criticality <= 5 or (address and not ip(address)):
        abort(400, "Invalid asset")
    conn = db()
    with conn:
        conn.execute(
            """INSERT INTO assets(hostname,ip,os,type,owner,tags,criticality,enabled) VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(hostname) DO UPDATE SET ip=excluded.ip,os=excluded.os,type=excluded.type,
               owner=excluded.owner,tags=excluded.tags,criticality=excluded.criticality,enabled=excluded.enabled""",
            (hostname, ip(address), form("os"), form("type"), form("owner"), form("tags"), criticality,
             int(form("enabled") == "1")))
        audit("asset_update", hostname)
    return message("Asset saved", "web.listing", page="assets")


@operations.post("/notifications")
@require("analyst")
def acknowledge():
    with db():
        db().execute("UPDATE notifications SET acknowledged=1 WHERE id=?", (identifier(),))
        audit("notification_acknowledged", identifier())
    return message("Notification acknowledged", "web.listing", page="notifications")


def csv_safe(value):
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("\t", "\r", "\n") or value.lstrip()[:1] in ("=", "+", "-", "@") else value


def report_body(conn, kind, case_id, hours):
    since = int(time.time()) - hours * 3600
    if kind == "Incident investigation":
        case = conn.execute("SELECT * FROM incidents WHERE id=?", (case_id,)).fetchone()
        if not case:
            abort(404, "Incident ID was not found")
        alerts = [dict(row) for row in conn.execute(
            "SELECT id,title,severity,confidence,technique FROM alerts WHERE incident_id=? LIMIT 200", (case_id,))]
        return {"case": dict(case), "alerts": alerts, "evidence": [
            dict(row) for row in conn.execute("SELECT alert_id,event_id FROM evidence JOIN alerts ON id=alert_id "
                                              "WHERE incident_id=? LIMIT 500", (case_id,))]}
    if kind == "Asset risk":
        from .web import asset_risk
        return {"assets": [dict(row) | {"risk": asset_risk(conn, row["id"])} for row in conn.execute(
            "SELECT id,hostname,criticality,enabled FROM assets ORDER BY last_seen DESC LIMIT 200")]}
    if kind == "ATT&CK coverage":
        return {"coverage": [{"rule": row["id"], "technique": row["technique"]} for row in rules(conn).values()]}
    result = dashboard_data(conn, hours)
    if kind in ("Threat detection", "Technical analyst"):
        result["alerts"] = [dict(row) for row in conn.execute(
            "SELECT id,title,severity,confidence,technique FROM alerts WHERE last_seen>=? "
            "ORDER BY last_seen DESC LIMIT 200", (since,))]
    return result


def report_file(data, fmt):
    if fmt == "json":
        return io.BytesIO(json.dumps(data, indent=2, ensure_ascii=False).encode()), "application/json"
    if fmt == "csv":
        text = io.StringIO(newline="")
        writer = csv.writer(text)
        writer.writerow(("section", "value"))
        for key, value in data.items():
            for row in value if isinstance(value, list) else [value]:
                writer.writerow((csv_safe(key), csv_safe(json.dumps(row, ensure_ascii=False)
                                                         if isinstance(row, (dict, list)) else row)))
        return io.BytesIO(text.getvalue().encode("utf-8-sig")), "text/csv"
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [Paragraph(escape("SentinelGuard | " + data["title"]), styles["Title"])]
    for key, value in data.items():
        story.append(Paragraph(escape(key.replace("_", " ").title()), styles["Heading2"]))
        for row in value if isinstance(value, list) else [value]:
            story.append(Paragraph(escape(str(row)), styles["BodyText"]))
            story.append(Spacer(1, 4))
    SimpleDocTemplate(output, title=data["title"]).build(story)
    output.seek(0)
    return output, "application/pdf"


@operations.post("/reports")
@require("analyst")
def report():
    kind, fmt = form("kind"), form("format")
    if kind not in REPORTS or fmt not in {"json", "csv", "pdf"}:
        abort(400, "Invalid report selection")
    conn = db()
    now = int(time.time())
    hours = 168 if kind == "Weekly security summary" else period()
    findings = report_body(conn, kind, identifier(), hours)
    with conn:
        report_id = conn.execute("INSERT INTO reports(kind,actor,created,since) VALUES(?,?,?,?)",
                                 (kind, g.user["name"], now, now - hours * 3600)).lastrowid
        payload = dict(title=kind, report_id=report_id, generated_utc=now, period_start_utc=now-hours*3600,
                       summary="Review correlated findings and validate the supporting evidence.",
                       limitations="Results depend on ingested telemetry. Detailed sections are bounded.") | findings
        output, mime = report_file(payload, fmt)
        audit("report_generated", str(report_id))
    return send_file(output, download_name=f"sentinelguard-{report_id}.{fmt}", mimetype=mime, as_attachment=True)
