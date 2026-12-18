import json
import os
import time

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from .db import db
from .detection import rules
from .security import Account, audit, limit, require

web = Blueprint("web", __name__)
PAGE = 50
FAKE_HASH = generate_password_hash("unavailable")
TABLES = {
    "events": ("events", "ts", ("host", "username", "src_ip", "action", "message"),
               "id,ts,host,src_ip,username,action,outcome,message"),
    "alerts": ("alerts", "last_seen", ("title", "severity", "status", "group_key"),
               "id,last_seen,title,severity,confidence,status,count,technique"),
    "incidents": ("incidents", "created", ("title", "severity", "status"),
                  "id,created,title,severity,confidence,status,analyst"),
    "assets": ("assets", "last_seen", ("hostname", "ip", "owner"),
               "id,hostname,ip,os,owner,criticality,last_seen,enabled"),
    "sources": ("sources", "last_seen", ("name", "kind", "error"),
                "id,name,kind,path,enabled,last_seen,error"),
    "errors": ("errors", "ts", ("reason", "excerpt"), "id,ts,source_id,line,reason,excerpt"),
    "audit": ("audit", "ts", ("actor", "action", "detail"), "id,ts,actor,action,detail"),
    "users": ("users", "id", ("name", "role"), "id,name,role,locked_until"),
    "notifications": (
        "(SELECT n.*, (SELECT group_concat(channel || ': ' || status) FROM deliveries "
        "WHERE notification_id=n.id) AS delivery FROM notifications n)",
        "created", (), "id,created,alert_id,acknowledged,delivery"),
    "reports": ("reports", "created", ("actor", "kind"), "id,created,kind,actor,since"),
    "intelligence": ("iocs", "value", ("value", "kind", "description"), "value,kind,description"),
}
ADMIN_PAGES = {"users", "audit", "sources", "errors"}
ALERT_STATES = ("New", "Investigating", "Acknowledged", "Resolved", "False positive")
CASE_STATES = ("New", "Triage", "Investigation", "Containment", "Eradication", "Recovery", "Closed")
TECHNIQUES = {
    "T1110": ("Brute Force", "Credential Access", "Repeated attempts to authenticate."),
    "T1110.003": ("Password Spraying", "Credential Access", "Attempts across multiple accounts."),
    "T1078": ("Valid Accounts", "Multiple tactics", "Potential abuse of existing accounts."),
    "T1685.005": ("Clear Windows Event Logs", "Defense Impairment", "Removal of Windows event records."),
    "T1136.001": ("Local Account", "Persistence", "Creation of a local account."),
    "T1098": ("Account Manipulation", "Persistence / Privilege Escalation", "Changes to existing accounts."),
    "T1053.005": ("Scheduled Task", "Execution / Persistence / Privilege Escalation", "Windows task scheduling."),
    "T1543.003": ("Windows Service", "Persistence / Privilege Escalation", "Creation or change of a Windows service."),
    "T1685.001": ("Disable or Modify Windows Event Log", "Defense Impairment", "Interference with event logging."),
    "T1059.001": ("PowerShell", "Execution", "Execution through PowerShell."),
    "T1059": ("Command and Scripting Interpreter", "Execution", "Execution through an interpreter."),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation / Defense Evasion", "Elevation using sudo."),
    "T1190": ("Exploit Public-Facing Application", "Initial Access", "Attempts against exposed applications."),
}


def signin(name, password):
    conn = db()
    observed = conn.execute("SELECT password FROM users WHERE name=?", (name,)).fetchone()
    password_hash = observed["password"] if observed else FAKE_HASH
    valid = check_password_hash(password_hash, password)
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        now = int(time.time())
        if user and user["locked_until"] > now:
            return None
        if user and valid and user["password"] == password_hash:
            conn.execute("UPDATE users SET failures=0,locked_until=0 WHERE id=?", (user["id"],))
            audit("login", actor=name)
            return user
        if user:
            failures = user["failures"] + 1
            conn.execute("UPDATE users SET failures=?,locked_until=? WHERE id=?",
                         (0 if failures >= 5 else failures, now + 300 if failures >= 5 else 0, user["id"]))
        audit("login_failed", actor=name)


@web.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        limit("login:" + str(request.remote_addr), 15)
        name = request.form.get("username", "").strip().lower()[:80]
        user = signin(name, request.form.get("password", "")[:512])
        if user:
            session.clear()
            session.permanent = True
            login_user(Account(user))
            return redirect(url_for("web.dashboard"))
        return render_template("login.html", error="Sign-in failed. Try again later."), 401
    return render_template("login.html")


@web.post("/logout")
@require()
def logout():
    with db():
        audit("logout")
    logout_user()
    session.clear()
    return redirect(url_for("web.login"))


def period():
    hours = request.args.get("hours", 24, type=int)
    return hours if hours in (1, 24, 168, 720, 8760) else 24


def dashboard_data(conn, hours):
    now = int(time.time())
    start = now - hours * 3600
    def count(sql, args=()):
        return conn.execute(sql, args).fetchone()[0]
    def rows(sql, args=()):
        return [dict(row) for row in conn.execute(sql, args)]
    duration = hours * 3600 // 24
    observed = dict(conn.execute("SELECT (ts-?)/?, count(*) FROM events WHERE ts BETWEEN ? AND ? GROUP BY 1",
                                 (start, duration, start, now - 1)))
    alert_spark = dict(conn.execute(
        "SELECT (last_seen-?)/?, count(*) FROM alerts WHERE last_seen BETWEEN ? AND ? GROUP BY 1",
        (start, duration, start, now)))
    incident_spark = dict(conn.execute(
        "SELECT (created-?)/?, count(*) FROM incidents WHERE created BETWEEN ? AND ? GROUP BY 1",
        (start, duration, start, now)))
    return {
        "total": count("SELECT count(*) FROM events WHERE ts BETWEEN ? AND ?", (start, now)),
        "rate": count("SELECT count(*) FROM events WHERE ingested BETWEEN ? AND ?", (now - 60, now)),
        "assets": count("SELECT count(*) FROM assets WHERE enabled=1"),
        "sources": count("SELECT count(*) FROM sources WHERE enabled=1"),
        "source_errors": count("SELECT count(*) FROM sources WHERE enabled=1 AND error IS NOT NULL"),
        "rules": len(rules(conn)),
        "open": count("SELECT count(*) FROM incidents WHERE status!='Closed'"),
        "closed": count("SELECT count(*) FROM incidents WHERE status='Closed'"),
        "iocs": count("SELECT count(*) FROM iocs"),
        "timeline": [{"ts": start + i * duration, "count": observed.get(i, 0)} for i in range(24)],
        "sparks": {
            "total": [observed.get(i, 0) for i in range(24)],
            "open": [incident_spark.get(i, 0) for i in range(24)],
            # Event activity is a useful low-cost proxy for source activity.
            "sources": [observed.get(i, 0) for i in range(24)],
            "alerts": [alert_spark.get(i, 0) for i in range(24)],
        },
        "severity": rows("SELECT severity,count(*) AS total FROM alerts WHERE last_seen BETWEEN ? AND ? GROUP BY severity", (start, now)),
        "techniques": rows("SELECT technique,count(*) AS total FROM alerts WHERE last_seen BETWEEN ? AND ? "
                          "AND technique!='' GROUP BY technique ORDER BY total DESC LIMIT 10", (start, now)),
        "rules_hit": rows("SELECT rule,sum(count) AS total FROM alerts WHERE last_seen BETWEEN ? AND ? "
                         "GROUP BY rule ORDER BY total DESC LIMIT 8", (start, now)),
        "ips": rows("SELECT e.src_ip,count(DISTINCT a.id) AS total FROM alerts a JOIN evidence x ON x.alert_id=a.id "
                    "JOIN events e ON e.id=x.event_id WHERE a.last_seen BETWEEN ? AND ? AND e.src_ip IS NOT NULL "
                    "GROUP BY e.src_ip ORDER BY total DESC LIMIT 8", (start, now)),
        "asset_risk": rows(
            """SELECT a.id,a.hostname,a.criticality,
               min(100,a.criticality*10+coalesce(f.max_cvss*4,0)+
               min(30,coalesce(al.alert_count,0)*5)) AS risk
               FROM assets a
               LEFT JOIN (SELECT asset_id,max(cvss) AS max_cvss
                          FROM findings GROUP BY asset_id) f ON f.asset_id=a.id
               LEFT JOIN (SELECT e.asset_id,count(DISTINCT x.alert_id) AS alert_count
                          FROM events e JOIN evidence x ON x.event_id=e.id
                          GROUP BY e.asset_id) al ON al.asset_id=a.id
               WHERE a.enabled=1
               ORDER BY risk DESC,a.hostname LIMIT 6"""
        ),
        "ticker": rows(
            """SELECT id,ts,host,category,action,severity,message FROM events
               WHERE ts BETWEEN ? AND ? ORDER BY ts DESC,id DESC LIMIT 8""",
            (start, now),
        ),
        "recent_alerts": rows("SELECT id,title,severity,last_seen FROM alerts WHERE last_seen BETWEEN ? AND ? "
                              "ORDER BY last_seen DESC LIMIT 6", (start, now)),
        "recent_incidents": rows("SELECT id,title,severity,status FROM incidents WHERE created BETWEEN ? AND ? "
                                 "ORDER BY created DESC LIMIT 6", (start, now)),
    }


@web.get("/")
@require()
def dashboard():
    providers = [
        name for name, enabled in (
            ("AbuseIPDB", os.getenv("SENTINELGUARD_ABUSEIPDB_KEY")),
            ("VirusTotal", os.getenv("SENTINELGUARD_VIRUSTOTAL_KEY")),
            ("NVD", os.getenv("SENTINELGUARD_NVD_ENABLED") == "1"),
        ) if enabled
    ]
    return render_template("dashboard.html", data=dashboard_data(db(), period()), hours=period(),
                           providers=providers)


def search_results(conn, query, include_users):
    term = query.lower()
    results = []

    for row in conn.execute(
        """SELECT id,host,username,src_ip,action,outcome FROM events
           WHERE instr(lower(coalesce(host,'') || ' ' || coalesce(username,'') || ' ' ||
                             coalesce(src_ip,'') || ' ' || coalesce(dst_ip,'') || ' ' ||
                             coalesce(action,'')),?)>0
           ORDER BY ts DESC,id DESC LIMIT 8""", (term,)
    ):
        label = row["host"] or row["username"] or row["src_ip"] or f"Event {row['id']}"
        meta = " · ".join(value for value in (row["action"], row["outcome"], row["src_ip"]) if value)
        results.append({"kind": "event", "label": label, "meta": meta,
                        "href": url_for("web.detail", kind="events", item=row["id"])})

    for row in conn.execute(
        """SELECT id,title,severity,status,technique FROM alerts
           WHERE instr(lower(title || ' ' || severity || ' ' || status || ' ' ||
                             coalesce(technique,'')),?)>0
           ORDER BY last_seen DESC,id DESC LIMIT 8""", (term,)
    ):
        results.append({
            "kind": "alert", "label": row["title"],
            "meta": " · ".join(value for value in (row["severity"], row["status"], row["technique"]) if value),
            "href": url_for("web.detail", kind="alerts", item=row["id"]),
        })

    for row in conn.execute(
        """SELECT id,hostname,ip,owner FROM assets
           WHERE instr(lower(coalesce(hostname,'') || ' ' || coalesce(ip,'') || ' ' ||
                             coalesce(owner,'')),?)>0
           ORDER BY hostname LIMIT 8""", (term,)
    ):
        results.append({
            "kind": "asset", "label": row["hostname"],
            "meta": " · ".join(value for value in (row["ip"], row["owner"]) if value),
            "href": url_for("web.detail", kind="assets", item=row["id"]),
        })

    if include_users:
        for row in conn.execute(
            """SELECT id,name,role FROM users
               WHERE instr(lower(name || ' ' || role),?)>0
               ORDER BY name LIMIT 8""", (term,)
        ):
            results.append({
                "kind": "user", "label": row["name"], "meta": row["role"],
                "href": url_for("web.listing", page="users", q=row["name"]),
            })
    return results[:20]


@web.get("/search")
@require()
def search():
    query = request.args.get("q", "").strip()[:120]
    if len(query) < 2:
        return jsonify(results=[])
    return jsonify(results=search_results(db(), query, g.user["role"] == "admin"))


@web.get("/events/live")
@require()
def live_events():
    severity = request.args.get("severity", "")
    if severity not in {"", "low", "medium", "high", "critical"}:
        abort(400, "Invalid severity")
    after = max(0, request.args.get("after", 0, type=int))
    if severity:
        rows = db().execute(
            """SELECT id,ts,host,action,severity,message FROM events
               WHERE id>? AND severity=? ORDER BY id LIMIT ?""",
            (after, severity, 50),
        ).fetchall()
    else:
        rows = db().execute(
            """SELECT id,ts,host,action,severity,message FROM events
               WHERE id>? ORDER BY id LIMIT ?""", (after, 50)
        ).fetchall()
    return jsonify(events=[dict(row) for row in rows])


def views_for(conn, user_id):
    return [dict(row) for row in conn.execute(
        "SELECT id,name,page,filters,updated FROM saved_views WHERE user_id=? ORDER BY updated DESC",
        (user_id,)
    )]


@web.get("/list/<page>")
@require()
def listing(page):
    if page not in TABLES:
        abort(404)
    if page in ADMIN_PAGES and g.user["role"] != "admin":
        abort(403)
    table, sort, fields, columns = TABLES[page]
    q = request.args.get("q", "")[:150]
    direction = "ASC" if request.args.get("sort") == "oldest" else "DESC"
    index = min(1000, max(1, request.args.get("page", 1, type=int)))
    conditions = []
    args = []
    if q and fields:
        conditions.append("(" + " OR ".join(f"instr(lower({field}),lower(?))>0" for field in fields) + ")")
        args.extend([q] * len(fields))
    if request.args.get("hours") and page in {"events", "alerts", "incidents"}:
        conditions.append(f"{sort}>=?")
        args.append(int(time.time()) - period() * 3600)
    for field in ("severity", "status"):
        if request.args.get(field) and field in columns.split(","):
            conditions.append(f"{field}=?")
            args.append(request.args[field][:40])
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    # All identifiers and sort clauses are selected from code-owned constants.
    tie = f",id {direction}" if sort not in {"id", "value"} else ""
    query = f"SELECT {columns} FROM {table}{where} ORDER BY {sort} {direction}{tie}"  # nosec B608
    rows = db().execute(query + " LIMIT ? OFFSET ?", (*args, PAGE + 1, (index - 1) * PAGE)).fetchall()
    current_filters = dict(q=q, sort=request.args.get("sort", ""), hours=request.args.get("hours", ""),
                           severity=request.args.get("severity", ""), status=request.args.get("status", ""))
    return render_template("list.html", page=page, rows=rows[:PAGE], fields=columns.split(","),
                           index=index, more=len(rows) > PAGE and index < 1000, q=q,
                           hours=request.args.get("hours", ""), sort=request.args.get("sort", ""),
                           severity=request.args.get("severity", ""), status=request.args.get("status", ""),
                           saved_views=views_for(db(), g.user["id"]), current_filters=current_filters)


@web.get("/detail/<kind>/<int:item>")
@require()
def detail(kind, item):
    if kind not in {"events", "alerts", "incidents", "assets"} or not 0 < item < 2**63:
        abort(404)
    conn = db()
    row = conn.execute(f"SELECT * FROM {kind} WHERE id=?", (item,)).fetchone()  # nosec B608
    if row is None:
        abort(404)
    values = dict(row)
    values.pop("fingerprint", None)
    values.pop("raw", None)
    related = []
    timeline = []
    findings = []
    statuses = ()
    technique = None
    if kind == "alerts":
        related = conn.execute("SELECT e.id,e.ts,e.host,e.message FROM evidence x JOIN events e ON e.id=x.event_id "
                               "WHERE x.alert_id=? ORDER BY e.ts LIMIT 100", (item,)).fetchall()
        timeline = conn.execute("SELECT * FROM timeline WHERE alert_id=? ORDER BY ts,id LIMIT 200", (item,)).fetchall()
        statuses = ALERT_STATES
        technique = TECHNIQUES.get(values.get("technique"))
    elif kind == "incidents":
        related = conn.execute("SELECT id,title,severity,status FROM alerts WHERE incident_id=? LIMIT 100",
                               (item,)).fetchall()
        timeline = conn.execute("SELECT * FROM timeline WHERE incident_id=? ORDER BY ts,id LIMIT 200", (item,)).fetchall()
        statuses = CASE_STATES
    elif kind == "assets":
        related = conn.execute("SELECT id,ts,source_id,message FROM events WHERE asset_id=? ORDER BY ts DESC LIMIT 100",
                               (item,)).fetchall()
        findings = conn.execute("SELECT * FROM findings WHERE asset_id=? ORDER BY cvss DESC LIMIT 100", (item,)).fetchall()
        values["risk"] = asset_risk(conn, item)
    return render_template("detail.html", kind=kind, item=item, values=values, related=related,
                           timeline=timeline, statuses=statuses, findings=findings, technique=technique)


def asset_risk(conn, item):
    return conn.execute(
        """SELECT min(100, a.criticality*10 + coalesce((SELECT max(cvss)*4 FROM findings WHERE asset_id=a.id),0)
           + min(30, (SELECT count(DISTINCT al.id)*5 FROM alerts al JOIN evidence x ON x.alert_id=al.id
            JOIN events e ON e.id=x.event_id WHERE e.asset_id=a.id
            AND al.status NOT IN ('Resolved','False positive')))) FROM assets a WHERE a.id=?""",
        (item,)).fetchone()[0]


@web.get("/coverage")
@require()
def coverage():
    active = list(rules(db()).values())
    hits = dict(db().execute("SELECT technique,count(*) FROM alerts GROUP BY technique"))
    return render_template("coverage.html", techniques=TECHNIQUES, active=active, hits=hits)


@web.get("/rules")
@require()
def rule_list():
    conn = db()
    return render_template("rules.html", rules=rules(conn, False), active=rules(conn))


@web.get("/health")
@require()
def health():
    conn = db()
    values = dict(journal=conn.execute("PRAGMA journal_mode").fetchone()[0],
                  schema=conn.execute("PRAGMA user_version").fetchone()[0],
                  db_bytes=conn.execute("PRAGMA page_count").fetchone()[0] *
                  conn.execute("PRAGMA page_size").fetchone()[0],
                  enabled_rules=len(rules(conn)),
                  parse_errors=conn.execute("SELECT count(*) FROM errors").fetchone()[0],
                  collector_heartbeat=conn.execute(
                      "SELECT value FROM settings WHERE key='collector_heartbeat'").fetchone())
    heartbeat = values["collector_heartbeat"]
    values["collector_heartbeat"] = datetime_utc(int(heartbeat[0])) if heartbeat else "Waiting for first poll"
    return render_template("health.html", values=values)


def datetime_utc(value):
    from datetime import UTC, datetime
    return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


@web.get("/help")
@require()
def help_page():
    return render_template("help.html")


@web.post("/live")
@require()
def live():
    return redirect(url_for("web.listing", page="events", hours=1, live=1))


def json_form(field):
    try:
        return json.loads(request.form.get(field, ""))
    except (ValueError, RecursionError):
        abort(400, "Invalid JSON")


def message(text, endpoint, **params):
    flash(text)
    return redirect(url_for(endpoint, **params))
