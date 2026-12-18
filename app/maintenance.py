import logging
import os
import re
import threading
import time
from getpass import getpass

import click
from flask import current_app
from werkzeug.security import generate_password_hash

from .config import env_int
from .db import backup, connect, db, migrate
from .ingest import import_file, ingest, remote_records
from .security import audit

LOG = logging.getLogger(__name__)


def demo_events(now):
    host = "synthetic-workstation"
    yield dict(ts=now-180, host=host, event_code=4624, src_ip="192.0.2.82", username="analyst")
    for step in range(5):
        yield dict(ts=now-120+step, host=host, event_code=4625, src_ip="192.0.2.10", username="sam")
        yield dict(ts=now-110+step, host="synthetic-ssh", category="auth", action="login",
                   channel="ssh", src_ip="198.51.100.20", username=f"example{step}", outcome="failure")
    yield dict(ts=now-70, host=host, event_code=4624, src_ip="192.0.2.10", username="sam")
    yield dict(ts=now-60, host=host, event_code=4104, message="Synthetic marker: -EncodedCommand [redacted]")
    yield dict(ts=now-50, host=host, event_code=4732)
    yield dict(ts=now-40, host=host, event_code=1102)
    yield dict(ts=now-30, host="synthetic-web", category="web", action="http_request",
               src_ip="203.0.113.10", target="/.env", message="Synthetic sensitive-path request")
    yield dict(ts=now-20, host="synthetic-network", category="firewall", action="connect",
               dst_ip="203.0.113.45", message="Synthetic reserved-address indicator")


def reset_demo(conn):
    with conn:
        ids = conn.execute("SELECT id FROM sources WHERE name='synthetic:demo'").fetchone()
        if ids is None:
            return
        source_id = ids["id"]
        conn.execute("""CREATE TEMP TABLE IF NOT EXISTS demo_only_alerts(id INTEGER PRIMARY KEY)""")
        conn.execute("DELETE FROM demo_only_alerts")
        conn.execute("""INSERT INTO demo_only_alerts SELECT DISTINCT alert_id FROM evidence
          JOIN events ON event_id=events.id WHERE source_id=?
          AND NOT EXISTS(SELECT 1 FROM evidence other JOIN events real ON other.event_id=real.id
                         WHERE other.alert_id=evidence.alert_id AND real.source_id!=?)""",
                     (source_id, source_id))
        conn.execute("DELETE FROM notifications WHERE alert_id IN (SELECT id FROM demo_only_alerts)")
        conn.execute("DELETE FROM timeline WHERE alert_id IN (SELECT id FROM demo_only_alerts)")
        conn.execute("DELETE FROM alerts WHERE id IN (SELECT id FROM demo_only_alerts)")
        conn.execute("DELETE FROM events WHERE source_id=?", (source_id,))
        conn.execute("DELETE FROM errors WHERE source_id=?", (source_id,))
        conn.execute("DELETE FROM sources WHERE id=?", (source_id,))
        conn.execute("""DELETE FROM assets WHERE hostname IN
          ('synthetic-workstation','synthetic-ssh','synthetic-web','synthetic-network')
          AND NOT EXISTS (SELECT 1 FROM events WHERE asset_id=assets.id)
          AND NOT EXISTS (SELECT 1 FROM findings WHERE asset_id=assets.id)""")
        conn.execute("DELETE FROM iocs WHERE value='203.0.113.45' AND description='Synthetic demo fixture'")
        conn.execute("DELETE FROM settings WHERE key='demo_clock'")


def retain(conn, before):
    removed = 0
    while True:
        with conn:
            count = conn.execute(
                """DELETE FROM events WHERE id IN (SELECT e.id FROM events e WHERE e.ts<?
                   AND NOT EXISTS (SELECT 1 FROM evidence x WHERE x.event_id=e.id)
                   ORDER BY e.ts LIMIT 1000)""", (before,)).rowcount
        removed += count
        if count < 1000:
            return removed


def register_cli(app):
    @app.cli.command("create-user")
    @click.argument("name")
    @click.option("--role", type=click.Choice(["admin", "analyst", "viewer"]), default="admin")
    def create_user(name, role):
        name = name.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{1,80}", name):
            raise click.ClickException("Invalid username")
        if db().execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
            raise click.ClickException("Username already exists")
        password = getpass("Password: ")
        if not 12 <= len(password) <= 512 or password != getpass("Confirm password: "):
            raise click.ClickException("Passwords must match and contain 12–512 characters")
        with db():
            db().execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                         (name, generate_password_hash(password), role))
            audit("cli_user_create", name)
        click.echo(f"Created {role} {name}")

    @app.cli.command("migrate")
    def migrate_command():
        migrate(current_app.config["DATABASE"])
        click.echo("Schema is up to date")

    @app.cli.command("demo")
    @click.option("--reset", is_flag=True)
    def demo(reset):
        conn = db()
        if not os.getenv("SENTINELGUARD_DEMO") == "1":
            raise click.ClickException("Enable SENTINELGUARD_DEMO=1 in an isolated instance")
        if reset:
            reset_demo(conn)
            click.echo("Removed synthetic events and alerts. Case records are preserved.")
        else:
            with conn:
                conn.execute("INSERT OR IGNORE INTO iocs VALUES('203.0.113.45','ip','Synthetic demo fixture')")
                row = conn.execute("SELECT value FROM settings WHERE key='demo_clock'").fetchone()
                now = int(row["value"]) if row else int(time.time())
                conn.execute("INSERT OR IGNORE INTO settings VALUES('demo_clock',?)", (str(now),))
            click.echo(ingest(conn, "synthetic:demo", "jsonl", remote_records(demo_events(now))))

    @app.cli.command("backup")
    @click.argument("path", type=click.Path(dir_okay=False))
    def backup_command(path):
        backup(current_app.config["DATABASE"], path)
        click.echo("Backup verified")

    @app.cli.command("restore-copy")
    @click.argument("snapshot", type=click.Path(exists=True, dir_okay=False))
    @click.argument("destination", type=click.Path(dir_okay=False))
    def restore_copy(snapshot, destination):
        conn = connect(snapshot)
        try:
            if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise click.ClickException("Snapshot failed integrity check")
        finally:
            conn.close()
        backup(snapshot, destination)
        migrate(destination)
        click.echo("Restored to a new database")

    @app.cli.command("retain")
    @click.option("--days", type=click.IntRange(1, 3650), default=90)
    def retain_command(days):
        click.echo(f"Removed {retain(db(), int(time.time())-days*86400)} unlinked events")

    @app.cli.command("import-log")
    @click.argument("path", type=click.Path(exists=True, dir_okay=False))
    @click.argument("name")
    @click.argument("kind")
    def import_log(path, name, kind):
        from .operations import valid_source
        if not valid_source(name, kind):
            raise click.ClickException("Invalid source or format")
        with open(path, "rb") as stream:
            click.echo(import_file(db(), stream, name, kind))


def serve(app):
    from waitress import create_server

    from .collectors import open_syslog, poll, poll_syslog
    from .notifications import dispatch
    stop = threading.Event()

    def run_collectors():
        listener = None
        try:
            configured = os.getenv("SENTINELGUARD_SYSLOG_PORT")
            if configured:
                try:
                    listener = open_syslog(env_int("SENTINELGUARD_SYSLOG_PORT", 514, 1, 65535))
                except (ValueError, OSError, OverflowError):
                    LOG.exception("Could not start optional localhost syslog")
            while not stop.is_set():
                with app.app_context():
                    try:
                        conn = db()
                        poll(conn)
                        if listener:
                            poll_syslog(conn, listener)
                        with conn:
                            conn.execute("INSERT OR REPLACE INTO settings VALUES('collector_heartbeat',?)",
                                         (str(int(time.time())),))
                        dispatch(conn)
                    except Exception:
                        LOG.exception("Collector iteration failed")
                stop.wait(5)
        finally:
            if listener:
                listener.close()

    server = create_server(app, host="127.0.0.1",
                           port=env_int("SENTINELGUARD_PORT", 8080, 1, 65535), threads=4,
                           max_request_body_size=app.config["MAX_CONTENT_LENGTH"])
    worker = threading.Thread(target=run_collectors, name="file-collector", daemon=True)
    worker.start()
    LOG.info("SentinelGuard is listening on %s:%s", server.effective_host, server.effective_port)
    try:
        server.run()
    finally:
        stop.set()
        server.close()
        worker.join(12)
