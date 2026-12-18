import io
import json
import re
import time
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.collectors import poll, poll_syslog
from app.db import backup, connect, db, migrate
from app.detection import defaults, matches, rule_hash, rules
from app.ingest import ingest, remote_records
from app.integrations import indicator, lookup, netguard_import
from app.maintenance import demo_events, reset_demo, retain
from app.notifications import dispatch
from app.operations import csv_safe
from app.parsers import normalize, records

CASES = json.loads(Path(__file__).with_name("rule_cases.json").read_text())


@pytest.fixture
def app(tmp_path):
    result = create_app({"TESTING": True, "SECRET_KEY": "testing-only",
                         "DATABASE": str(tmp_path / "test.sqlite3")})
    with result.app_context(), db() as conn:
        for role in ("admin", "analyst", "viewer"):
            conn.execute("INSERT INTO users(name,role,password) VALUES(?,?,?)",
                         (role, role, generate_password_hash("valid test password")))
    return result


def sign_in(client, role="admin"):
    response = client.get("/login")
    csrf = re.search(rb'name="csrf" value="([^"]+)"', response.data)[1].decode()
    response = client.post("/login", data=dict(username=role, password="valid test password", csrf=csrf))
    assert response.status_code == 302
    return response


def test_invalid_upload_configuration_has_actionable_error(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELGUARD_UPLOAD_MIB", "not-a-size")
    with pytest.raises(ValueError, match="SENTINELGUARD_UPLOAD_MIB"):
        create_app({"TESTING": True, "SECRET_KEY": "testing-only",
                    "DATABASE": str(tmp_path / "invalid-config.sqlite3")})


def token(client):
    response = client.get("/login")
    return re.search(rb'name="csrf" value="([^"]+)"', response.data)[1].decode()


@pytest.mark.parametrize(("rule_id", "data"), CASES)
def test_rule(rule_id, data):
    rule = defaults()[rule_id]
    event = normalize(data, "")
    assert matches(rule, event, data)
    assert not matches(rule, normalize({}, ""), {})


def test_rule_case_coverage():
    assert {name for name, _ in CASES} == set(defaults())


def test_ingest_rolls_back_failed_batch_and_retry(tmp_path):
    path = tmp_path / "rollback.sqlite3"
    migrate(path)
    conn = connect(path)

    def broken_entries():
        yield 1, {"host": "first"}, '{"host":"first"}', None
        raise RuntimeError("synthetic stream failure")

    try:
        with pytest.raises(RuntimeError, match="synthetic stream failure"):
            ingest(conn, "synthetic:rollback", "jsonl", broken_entries())
        assert conn.execute("SELECT count(*) FROM sources").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 0
        assert ingest(conn, "synthetic:rollback", "jsonl", remote_records([{"host": "retry"}])) == {
            "accepted": 1, "duplicates": 0, "errors": 0
        }
    finally:
        conn.close()


def test_migrations_are_idempotent_and_reject_newer_schema(tmp_path):
    path = tmp_path / "migration.sqlite3"
    migrate(path)
    conn = connect(path)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()
    migrate(path)
    conn = connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == version
    finally:
        conn.close()
    conn = connect(path)
    try:
        conn.execute("PRAGMA user_version=999")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(RuntimeError, match="newer SentinelGuard version"):
        migrate(path)


def test_malformed_persisted_rule_is_rejected(tmp_path):
    path = tmp_path / "malformed-rule.sqlite3"
    migrate(path)
    conn = connect(path)
    try:
        conn.execute("INSERT INTO rules(id,enabled,body) VALUES(?,?,?)",
                     ("broken", 1, json.dumps({"id": "broken"})))
        conn.commit()
        with pytest.raises(ValueError, match="Invalid rule"):
            rules(conn)
    finally:
        conn.close()


@pytest.mark.parametrize(("rule_id", "data"), CASES)
def test_rule_alerts_from_ingestion(rule_id, data, tmp_path):
    path = tmp_path / "rules.sqlite3"
    migrate(path)
    conn = connect(path)
    try:
        rule = defaults()[rule_id]
        count = rule["threshold"]
        data = {"host": "synthetic", "src_ip": "192.0.2.10", "ts": 600, **data}
        events = [
            data | {"sequence": i, "username": f"synthetic-{i}"}
            if rule_id == "password-spray" else data | {"sequence": i}
            for i in range(count)
        ]
        ingest(conn, "synthetic:test", "jsonl", remote_records(events[:-1]))
        assert conn.execute("SELECT id FROM alerts WHERE rule=?", (rule_id,)).fetchone() is None
        ingest(conn, "synthetic:test", "jsonl", remote_records(events[-1:]))
        alert = conn.execute("SELECT id FROM alerts WHERE rule=?", (rule_id,)).fetchone()
        assert alert is not None
        assert conn.execute("SELECT count(*) FROM evidence WHERE alert_id=?", (alert["id"],)).fetchone()[0] == count
    finally:
        conn.close()


def test_auth_and_navigation(app):
    client = app.test_client()
    assert client.get("/").status_code == 302
    assert client.post("/login", data={}).status_code == 400
    sign_in(client)
    response = client.get("/")
    cookies = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookies and "SameSite=Lax" in cookies
    assert b'class="top-nav"' in response.data
    assert b"Investigate" in response.data
    for path in ("/", "/?live=1", "/list/events", "/list/alerts", "/list/incidents", "/list/assets",
                 "/list/users", "/list/errors", "/list/audit", "/list/sources", "/list/reports",
                 "/list/intelligence", "/list/notifications", "/rules", "/coverage", "/health",
                 "/upload", "/netguard", "/help"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.headers["Content-Security-Policy"]
    assert client.get("/logout").status_code == 405
    assert client.post("/logout", data={"csrf": token(client)}).status_code == 302
    assert client.get("/").status_code == 302


def test_viewer_rbac(app):
    client = app.test_client()
    sign_in(client, "viewer")
    assert client.get("/").status_code == 200
    for path in ("/list/audit", "/upload", "/netguard", "/list/users"):
        assert client.get(path).status_code == 403
    for path in ("/reports", "/case/alerts", "/assets", "/manage/sources", "/intelligence"):
        assert client.post(path, data={"csrf": token(client)}).status_code == 403


def test_lockout(app):
    client = app.test_client()
    client.get("/login")
    csrf = token(client)
    for _ in range(5):
        assert client.post("/login", data={"csrf": csrf, "username": "viewer", "password": "bad"}).status_code == 401
    assert client.post("/login", data={"csrf": csrf, "username": "viewer",
                                       "password": "valid test password"}).status_code == 401


def test_admin_provisioning_cli(app, monkeypatch):
    monkeypatch.setattr("app.maintenance.getpass", lambda _prompt: "synthetic long password")
    result = app.test_cli_runner().invoke(args=["create-user", "new-admin"])
    assert result.exit_code == 0
    client = app.test_client()
    assert client.post("/login", data={"username": "new-admin", "password": "synthetic long password",
                                       "csrf": token(client)}).status_code == 302
    assert client.get("/list/users").status_code == 200


def test_api(app, monkeypatch):
    client = app.test_client()
    ingest_token, read_token = "I" * 32, "R" * 32
    monkeypatch.setenv("SENTINELGUARD_INGEST_TOKEN", ingest_token)
    monkeypatch.setenv("SENTINELGUARD_READ_TOKEN", read_token)
    path = "/api/v1/ingest"
    unauthorized = client.post(path)
    assert unauthorized.status_code == 401
    assert unauthorized.json == {
        "error": {"code": "unauthorized", "message": "Authentication required"}
    }
    with app.app_context():
        audit_detail = db().execute(
            "SELECT detail FROM audit WHERE action='api_error' ORDER BY id DESC LIMIT 1"
        ).fetchone()[0]
        assert "/api/v1/ingest 401:unauthorized" in audit_detail
        assert ingest_token not in audit_detail
    wrong_scope = client.post(path, json={}, headers={"Authorization": "Bearer " + read_token})
    assert wrong_scope.status_code == 401
    assert wrong_scope.json["error"]["code"] == "unauthorized"
    headers = {"Authorization": "Bearer " + ingest_token}
    invalid = client.post(path, json={"source": "host", "events": []}, headers=headers)
    assert invalid.status_code == 400
    assert invalid.json["error"]["code"] == "invalid_request"
    wrong_method = client.get(path)
    assert wrong_method.status_code == 405
    assert wrong_method.json["error"]["code"] == "method_not_allowed"
    body = {"source": "host", "events": [{"host": "abc", "message": "sensitive log"}]}
    assert client.post(path, json=body, headers=headers).json["accepted"] == 1
    assert client.post(path, json=body, headers=headers).json["duplicates"] == 1
    assert client.get("/api/v1/read/events", headers=headers).status_code == 401
    with_read = {"Authorization": "Bearer " + read_token}
    result = client.get("/api/v1/read/events?value=abc", headers=with_read)
    assert result.json["result"][0]["host"] == "abc"
    assert b"sensitive log" not in result.data
    assert client.post("/api/v1/read/events", headers=with_read).status_code == 405


def test_global_search_is_authenticated_role_aware_and_redacts_raw_event(app):
    with app.app_context():
        ingest(db(), "search-source", "jsonl", remote_records([{
            "host": "search-host", "username": "search-user",
            "message": "secret raw evidence should not be returned",
        }]))
    client = app.test_client()
    assert client.get("/search?q=search-host").status_code == 302
    sign_in(client, "admin")
    result = client.get("/search?q=search-host")
    assert result.status_code == 200
    assert result.json["results"][0]["kind"] == "event"
    assert result.json["results"][0]["href"].startswith("/detail/events/")
    assert "secret raw evidence" not in result.text

    client = app.test_client()
    sign_in(client, "viewer")
    result = client.get("/search?q=admin")
    assert result.status_code == 200
    assert not any(item["kind"] == "user" for item in result.json["results"])


def test_keyboard_triage_help_is_available(app):
    client = app.test_client()
    sign_in(client, "analyst")
    page = client.get("/help")
    assert page.status_code == 200
    assert b'id="shortcut-help"' in page.data
    assert b'j/k' in page.data


def test_saved_views_are_private_and_reusable(app):
    client = app.test_client()
    sign_in(client, "analyst")
    filters = json.dumps({"q": "search-host", "sort": "newest", "hours": "24",
                          "severity": "", "status": ""})
    response = client.post("/views", data={
        "csrf": token(client), "name": "My host triage", "page": "events", "filters": filters
    })
    assert response.status_code == 302
    with app.app_context():
        view_id = db().execute(
            "SELECT id FROM saved_views WHERE user_id=(SELECT id FROM users WHERE name='analyst')"
        ).fetchone()[0]
    response = client.get(f"/view/{view_id}")
    assert response.status_code == 302
    assert "q=search-host" in response.headers["Location"]

    client = app.test_client()
    sign_in(client, "viewer")
    assert client.get(f"/view/{view_id}").status_code == 404


def test_live_event_feed_is_authenticated_bounded_and_filterable(app):
    with app.app_context():
        ingest(db(), "live-source", "jsonl", remote_records([
            {"host": "live-host", "action": "observe", "severity": "high",
             "message": "live event"}
        ]))
    client = app.test_client()
    assert client.get("/events/live").status_code == 302
    sign_in(client, "viewer")
    result = client.get("/events/live?severity=high")
    assert result.status_code == 200
    assert result.json["events"][0]["host"] == "live-host"
    assert result.json["events"][0]["message"] == "live event"
    assert client.get("/events/live?severity=critical").json["events"] == []


def test_terminal_design_tokens_are_documented():
    css = Path("app/static/style.css").read_text(encoding="utf-8")
    design = Path("docs/UI_DESIGN.md").read_text(encoding="utf-8")
    assert "--terminal-green" in css
    assert "--severity-critical" in css
    assert "@media (prefers-reduced-motion: reduce)" in css
    assert "Saved views" in design
    assert "Focus states" in design


def test_parsers():
    xml = b'<Events><Event><System><EventID>4625</EventID><Computer>HOST</Computer><TimeCreated SystemTime="2024-01-01T00:00:00Z"/></System><EventData><Data Name="IpAddress">192.0.2.2</Data></EventData></Event></Events>'
    row = list(records(io.BytesIO(xml), "xml"))[0]
    event = normalize(row[1], row[2])
    assert event["event_code"] == "4625" and event["host"] == "host" and event["src_ip"] == "192.0.2.2"
    dtd = b'<!DOCTYPE Event [<!ENTITY mock "blocked">]><Event>&mock;</Event>'
    assert list(records(io.BytesIO(dtd), "xml"))[0][3]
    assert list(records(io.BytesIO(b"Id,MachineName\n1102,lab\n"), "csv"))[0][1]["Id"] == "1102"
    linux = b"Oct 12 03:12:13 lab sshd[99]: Failed password for invalid user demo from 192.0.2.4 port 4321 ssh2\n"
    assert list(records(io.BytesIO(linux), "linux"))[0][1]["outcome"] == "failure"
    web = b'192.0.2.4 - - [10/Oct/2025:13:55:36 -0700] "GET /.env HTTP/1.1" 404 3\n'
    assert list(records(io.BytesIO(web), "web"))[0][1]["target"] == "/.env"
    assert normalize({"src_ip": "invalid", "ts": "2024-01-01T05:30:00+05:30"}, "")["ts"] == 1704067200
    assert list(records(io.BytesIO(b"x" * 66000 + b"\n"), "text"))[0][3]


def test_ingestion_reports_and_cases(app):
    with app.app_context():
        conn = db()
        now = int(time.time())
        with conn:
            conn.execute("INSERT INTO iocs VALUES('203.0.113.45','ip','Synthetic demo fixture')")
        result = ingest(conn, "synthetic:demo", "jsonl", remote_records(demo_events(now)))
        assert result == {"accepted": 17, "duplicates": 0, "errors": 0}
        names = {row[0] for row in conn.execute("SELECT rule FROM alerts")}
        assert {"windows-failures", "ssh-failures", "password-spray", "local-ioc",
                "login-after-failures", "win-log-clear"} <= names
        case = conn.execute("SELECT id FROM incidents").fetchone()[0]
        alert = conn.execute("SELECT id FROM alerts WHERE rule='login-after-failures'").fetchone()[0]
        assert conn.execute("SELECT count(*) FROM evidence WHERE alert_id=?", (alert,)).fetchone()[0] == 6
        assert retain(conn, now + 1) > 0
        assert conn.execute("SELECT count(*) FROM evidence WHERE alert_id=?", (alert,)).fetchone()[0] == 6
    client = app.test_client()
    sign_in(client, "analyst")
    for path in ("/", f"/detail/alerts/{alert}", f"/detail/incidents/{case}"):
        response = client.get(path)
        assert response.status_code == 200
        if path.endswith(f"/alerts/{alert}"):
            assert b"Detection provenance" in response.data
            assert b"Rule hash" in response.data
            assert b"MITRE ATT&amp;CK" in response.data
    assert client.post("/case/incidents", data={"csrf": token(client), "id": case, "status": "Closed"}).status_code == 400
    assert client.post("/case/incidents", data={"csrf": token(client), "id": case, "status": "Triage"}).status_code == 302
    for fmt in ("pdf", "csv", "json"):
        response = client.post("/reports", data={"csrf": token(client), "kind": "Incident investigation",
                                                  "id": case, "format": fmt})
        assert response.status_code == 200
        assert response.headers["Content-Disposition"].endswith("." + fmt)
    assert csv_safe(" =1") == "' =1"
    with app.app_context():
        reset_demo(db())
        assert db().execute("SELECT count(*) FROM alerts").fetchone()[0] == 0


def test_alerts_record_rule_hash(app):
    with app.app_context():
        conn = db()
        ingest(conn, "synthetic:hash", "jsonl", remote_records([
            {"host": "synthetic", "event_code": 4625, "src_ip": "192.0.2.10", "sequence": index}
            for index in range(5)
        ]))
        row = conn.execute(
            "SELECT rule_hash FROM alerts WHERE rule='windows-failures'"
        ).fetchone()
        assert row["rule_hash"] == rule_hash(defaults()["windows-failures"])


def test_upload_xss_and_parse_errors(app):
    client = app.test_client()
    sign_in(client, "analyst")
    content = b'{bad}\n{"message":"<script>untrusted</script>"}\n'
    response = client.post("/upload", data={"csrf": token(client), "name": "upload", "kind": "jsonl",
                                            "log": (io.BytesIO(content), "../../unsafe.jsonl")})
    assert response.status_code == 302
    with app.app_context():
        conn = db()
        assert conn.execute("SELECT count(*) FROM errors").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 1
    page = client.get("/list/events")
    assert b"&lt;script&gt;untrusted" in page.data and b"<script>untrusted" not in page.data


def test_rejected_upload_is_audited_without_request_content(app):
    client = app.test_client()
    sign_in(client, "analyst")
    response = client.post("/upload", data={"csrf": token(client), "name": "invalid name", "kind": "jsonl"})
    assert response.status_code == 400
    with app.app_context():
        row = db().execute(
            "SELECT detail FROM audit WHERE action='upload_rejected' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["detail"] == "invalid source or format"


def test_collector_and_backup(app, tmp_path):
    logfile = tmp_path / "telemetry.log"
    logfile.write_bytes(b"one\nunfinished")
    with app.app_context(), db() as conn:
        conn.execute("INSERT INTO sources(name,kind,path) VALUES(?,?,?)", ("file", "text", str(logfile)))
    with app.app_context():
        conn = db()
        poll(conn)
        with logfile.open("ab") as stream:
            stream.write(b" record\n")
        poll(conn)
        poll(conn)
        logfile.rename(tmp_path / "rotated.log")
        logfile.write_bytes(b"new file\n")
        poll(conn)
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 3
    snapshot, restored = tmp_path / "snapshot.sqlite3", tmp_path / "restored.sqlite3"
    backup(app.config["DATABASE"], snapshot)
    backup(snapshot, restored)
    migrate(restored)
    with connect(restored) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 2
        assert conn.execute("SELECT count(*) FROM events").fetchone()[0] == 3
    conn.close()


def test_netguard_atomicity_and_intel_cache(app, monkeypatch):
    sample = {"hostname": "server", "cve": "CVE-2024-12345", "cvss": 7.2, "scanned": "2024-01-01T01:00:00Z"}
    with app.app_context():
        conn = db()
        with pytest.raises(ValueError):
            netguard_import(conn, [sample, {}])
        assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
        assert netguard_import(conn, [sample, sample]) == 2
        assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 1
        with pytest.raises(ValueError, match="globally"):
            lookup(conn, "abuseipdb", *indicator("192.0.2.1"))
        monkeypatch.setenv("SENTINELGUARD_ABUSEIPDB_KEY", "mock")

        class Response:
            status_code = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def iter_content(self, _size):
                yield b'{"data":{"abuseConfidenceScore":25,"totalReports":3}}'

        monkeypatch.setattr("app.integrations.requests.get", lambda *args, **kwargs: Response())
        assert lookup(conn, "abuseipdb", "ip", "8.8.8.8") == ({"confidence": 25, "reports": 3}, False)
        assert lookup(conn, "abuseipdb", "ip", "8.8.8.8")[1]


def test_netguard_native_report(app):
    report = {"generated_at": "2026-11-26T12:00:00Z", "findings": [
        {"host": "192.0.2.10", "port": 8080, "service": "http-proxy", "cve_id": None,
         "title": "Example service banner", "recommendation": "Review disclosure"},
    ]}
    with app.app_context():
        conn = db()
        with conn:
            conn.execute("INSERT INTO assets(hostname,ip) VALUES('lab','192.0.2.10')")
        assert netguard_import(conn, report) == 1
        assert netguard_import(conn, report) == 1
        assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 1
        item = conn.execute("SELECT title,service,hostname FROM findings JOIN assets ON asset_id=assets.id").fetchone()
        assert tuple(item) == ("Example service banner", "http-proxy 8080/tcp", "lab")


def test_syslog_parse_error(app):
    class Listener:
        packets = iter([b"Oct 12 03:12:13 lab sshd: Failed password for demo from 192.0.2.4 port 1234",
                        b"\xff"])

        def recv(self, _max_bytes):
            try:
                return next(self.packets)
            except StopIteration:
                raise BlockingIOError from None

    with app.app_context():
        conn = db()
        poll_syslog(conn, Listener())
        assert conn.execute("SELECT outcome FROM events").fetchone()[0] == "failure"
        assert conn.execute("SELECT count(*) FROM errors").fetchone()[0] == 1


def test_mcp_tools(monkeypatch):
    pytest.importorskip("mcp")
    import asyncio

    from integrations.hermes import server

    async def registered():
        return await server.mcp.list_tools()

    assert len(asyncio.run(registered())) == 12
    monkeypatch.setenv("SENTINELGUARD_READ_TOKEN", "R"*32)

    class Response:
        raw = type("Raw", (), {"read": staticmethod(lambda *args, **kwargs: b'{"result":[{"id":1}]}')})()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def raise_for_status(self):
            return None

    def get(url, **kwargs):
        assert url.endswith("/api/v1/read/alert")
        assert kwargs["params"]["id"] == 1
        assert kwargs["headers"]["Authorization"] == "Bearer " + "R"*32
        return Response()

    monkeypatch.setattr(server.requests, "get", get)
    assert server.sentinelguard_get_alert_details(1) == {"result": [{"id": 1}]}
    with pytest.raises(ValueError):
        server.sentinelguard_list_alerts(101)


def test_notification_delivery(app, monkeypatch):
    monkeypatch.setenv("SENTINELGUARD_WEBHOOK_URL", "https://notify.example.test")
    monkeypatch.delenv("SENTINELGUARD_SMTP_HOST", raising=False)
    monkeypatch.setenv("SENTINELGUARD_NOTIFY_MINIMUM", "high")
    sent = []
    monkeypatch.setattr("app.notifications.deliver", lambda *args: sent.append(args))
    with app.app_context():
        conn = db()
        ingest(conn, "unit", "jsonl", remote_records([{"event_code": 1102, "host": "synthetic"}]))
        dispatch(conn)
        dispatch(conn)
        assert len(sent) == 1 and sent[0][0] == "webhook" and sent[0][-1] == "high"
        assert conn.execute("SELECT status FROM deliveries").fetchone()[0] == "sent"


def test_case_link_and_bulk_update(app):
    with app.app_context():
        conn = db()
        ingest(conn, "unit", "jsonl", remote_records(
            [{"event_code": 1102, "host": "a"}, {"event_code": 4720, "host": "b"}]))
        low = conn.execute("SELECT id FROM alerts WHERE rule='win-account-create'").fetchone()[0]
        high = conn.execute("SELECT id FROM alerts WHERE rule='win-log-clear'").fetchone()[0]
    client = app.test_client()
    sign_in(client, "analyst")
    assert client.post("/case/alerts", data={"id": low, "csrf": token(client), "status": "New",
                                           "action": "create"}).status_code == 302
    with app.app_context():
        item = db().execute("SELECT id FROM incidents").fetchone()[0]
    assert client.post("/case/alerts", data={"id": high, "csrf": token(client), "status": "New",
                                           "action": "link", "target": item}).status_code == 302
    assert client.post("/alerts/bulk", data={"ids": f"{low},{high}", "csrf": token(client),
                                            "status": "Acknowledged"}).status_code == 302
    with app.app_context():
        assert db().execute("SELECT severity FROM incidents").fetchone()[0] == "high"
        assert db().execute("SELECT count(*) FROM alerts WHERE status='Acknowledged'").fetchone()[0] == 2
