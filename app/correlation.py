import json
import time

from .detection import GROUPS, SEVERITIES, matches, rule_hash

CORRELATION = dict(id="login-after-failures", version=1, title="Successful login after repeated failures",
                   confidence=80, severity="high", technique="T1078", window=600)
IOC_RULE = dict(id="local-ioc", version=1, title="Local indicator observed",
                confidence=70, severity="high", technique="", window=300)


def alert(conn, rule, group, events, ts, incident=False):
    key = str(group) if group is not None else "ungrouped"
    existing = conn.execute(
        """SELECT * FROM alerts WHERE rule=? AND version=? AND group_key=?
           AND ((status NOT IN ('Resolved','False positive') AND abs(last_seen-?)<=?)
                OR suppressed_until>?)
           ORDER BY last_seen DESC LIMIT 1""",
        (rule["id"], rule["version"], key, ts, rule["window"], int(time.time()))).fetchone()
    if existing:
        alert_id = existing["id"]
        conn.execute("UPDATE alerts SET count=count+1, first_seen=min(first_seen,?), "
                     "last_seen=max(last_seen,?) WHERE id=?", (ts, ts, alert_id))
    else:
        alert_id = conn.execute(
            """INSERT INTO alerts(rule,version,title,technique,severity,confidence,group_key,first_seen,last_seen,rule_hash)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (rule["id"], rule["version"], rule["title"], rule["technique"], rule["severity"],
             rule["confidence"], key, ts, ts, rule_hash(rule))).lastrowid
        if rule["severity"] in ("high", "critical"):
            conn.execute("INSERT INTO notifications(alert_id,created) VALUES(?,?)",
                         (alert_id, int(time.time())))
    conn.executemany("INSERT OR IGNORE INTO evidence VALUES(?,?)",
                     [(alert_id, event) for event in events])
    if incident and (not existing or not existing["incident_id"]):
        related = conn.execute(
            """SELECT DISTINCT i.id,i.severity FROM incidents i JOIN alerts a ON a.incident_id=i.id
               WHERE i.status!='Closed' AND a.group_key=? AND abs(a.last_seen-?)<=?
               ORDER BY i.id DESC LIMIT 1""", (key, ts, rule["window"])).fetchone()
        if related:
            case_id = related["id"]
            if SEVERITIES.index(rule["severity"]) > SEVERITIES.index(related["severity"]):
                conn.execute("UPDATE incidents SET severity=?,confidence=max(confidence,?) WHERE id=?",
                             (rule["severity"], rule["confidence"], case_id))
        else:
            case_id = conn.execute(
                """INSERT INTO incidents(title,severity,confidence,description,remediation,created)
                   VALUES(?,?,?,?,?,?)""",
                (rule["title"], rule["severity"], rule["confidence"],
                 "Observed repeated failures and a later success for the same account and source. "
                 "Possible account compromise requires analyst validation.",
                 "Review authentication and MFA records. Contact the account owner and assess session revocation.",
                 int(time.time()))).lastrowid
        conn.execute("UPDATE alerts SET incident_id=? WHERE id=?", (case_id, alert_id))
        conn.execute("INSERT INTO timeline(incident_id,alert_id,ts,actor,note) VALUES(?,?,?,?,?)",
                     (case_id, alert_id, int(time.time()), "correlation", "Linked correlated alert."))
    return alert_id


def analyze(conn, event, ruleset):
    data = json.loads(event["data"])
    for rule in ruleset.values():
        if not matches(rule, event, data):
            continue
        count = rule["threshold"]
        field = rule["group"]
        group = event[field]
        ids = [event["id"]]
        if count > 1:
            if group is None or field not in GROUPS:
                continue
            candidates = conn.execute(
                f"SELECT * FROM events WHERE {field}=? AND ts BETWEEN ? AND ? "  # nosec B608
                "ORDER BY ts DESC,id DESC LIMIT 250",
                (group, event["ts"] - rule["window"], event["ts"])).fetchall()
            matched = [row for row in candidates if matches(rule, dict(row), json.loads(row["data"]))]
            if rule["id"] == "password-spray":
                matched = list({row["username"]: row for row in matched if row["username"]}.values())
            if len(matched) < count:
                continue
            ids = list({event["id"], *(row["id"] for row in matched[:count])})
        alert(conn, rule, group, ids, event["ts"])
    indicators = {
        candidate.lower() for candidate in (event["src_ip"], event["dst_ip"], data.get("domain"),
                                            data.get("sha256")) if isinstance(candidate, str)
    }
    for value in indicators:
        if conn.execute("SELECT 1 FROM iocs WHERE value=?", (value,)).fetchone():
            alert(conn, IOC_RULE, value, [event["id"]], event["ts"])
    correlate(conn, event)


def correlate(conn, event):
    if event["action"] != "login" or not event["username"] or not event["src_ip"]:
        return
    ip, username, ts = event["src_ip"], event["username"], event["ts"]
    successful = [event] if event["outcome"] == "success" else conn.execute(
        """SELECT id,ts FROM events WHERE action='login' AND outcome='success'
           AND src_ip=? AND username=? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 5""",
        (ip, username, ts, ts + CORRELATION["window"])).fetchall()
    for success in successful:
        failures = conn.execute(
            """SELECT id FROM events WHERE action='login' AND outcome='failure'
               AND src_ip=? AND username=? AND ts BETWEEN ? AND ? AND (ts<? OR id<?)
               ORDER BY ts DESC LIMIT 20""",
            (ip, username, success["ts"] - CORRELATION["window"], success["ts"],
             success["ts"], success["id"])).fetchall()
        if len(failures) >= 5:
            already_linked = conn.execute(
                """SELECT 1 FROM alerts a JOIN evidence e ON e.alert_id=a.id
                   WHERE a.rule=? AND e.event_id=? LIMIT 1""",
                (CORRELATION["id"], success["id"])).fetchone()
            if not already_linked:
                alert(conn, CORRELATION, json.dumps([ip, username]),
                      [success["id"], *(row["id"] for row in failures)], success["ts"], incident=True)
