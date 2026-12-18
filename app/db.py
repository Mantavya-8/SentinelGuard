import sqlite3
from pathlib import Path
from typing import Union

from flask import current_app, g

MIGRATIONS = (
    """
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')), locked_until INTEGER DEFAULT 0,
      failures INTEGER DEFAULT 0);
    CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, detail TEXT NOT NULL);
    CREATE TABLE limits (key TEXT PRIMARY KEY, bucket INTEGER NOT NULL, count INTEGER NOT NULL);
    """,
    """
    CREATE TABLE sources (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
      path TEXT, enabled INTEGER DEFAULT 1, last_seen INTEGER, error TEXT, cursor TEXT);
    CREATE TABLE assets (id INTEGER PRIMARY KEY, hostname TEXT UNIQUE NOT NULL, first_seen INTEGER,
      last_seen INTEGER, ip TEXT, os TEXT, type TEXT, owner TEXT, tags TEXT, criticality INTEGER DEFAULT 1,
      enabled INTEGER DEFAULT 1);
    CREATE TABLE events (id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, ts INTEGER NOT NULL,
      ingested INTEGER NOT NULL, source_id INTEGER NOT NULL REFERENCES sources(id),
      asset_id INTEGER REFERENCES assets(id), host TEXT, username TEXT, src_ip TEXT, dst_ip TEXT,
      src_port INTEGER, dst_port INTEGER, process TEXT, pid INTEGER, parent TEXT, event_code TEXT,
      category TEXT, action TEXT, outcome TEXT, severity TEXT, message TEXT, data TEXT, raw TEXT);
    CREATE INDEX events_time ON events(ts DESC, id DESC);
    CREATE INDEX events_account ON events(action, src_ip, username, ts);
    CREATE INDEX events_source ON events(source_id, ts);
    CREATE INDEX events_asset ON events(asset_id, ts);
    CREATE TABLE errors (id INTEGER PRIMARY KEY, source_id INTEGER REFERENCES sources(id), ts INTEGER,
      line INTEGER, reason TEXT, excerpt TEXT);
    CREATE TABLE rules (id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, body TEXT);
    CREATE TABLE incidents (id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
      confidence INTEGER, status TEXT DEFAULT 'New', analyst TEXT, description TEXT,
      remediation TEXT, resolution TEXT, created INTEGER, closed INTEGER);
    CREATE TABLE alerts (id INTEGER PRIMARY KEY, rule TEXT NOT NULL, version INTEGER NOT NULL,
      title TEXT NOT NULL, technique TEXT, severity TEXT NOT NULL, confidence INTEGER NOT NULL,
      group_key TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
      count INTEGER DEFAULT 1, status TEXT DEFAULT 'New', analyst TEXT, suppressed_until INTEGER DEFAULT 0,
      incident_id INTEGER REFERENCES incidents(id));
    CREATE INDEX alerts_rule_group ON alerts(rule, group_key, last_seen DESC);
    CREATE INDEX alerts_time ON alerts(last_seen DESC);
    CREATE TABLE evidence (alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
      event_id INTEGER REFERENCES events(id) ON DELETE CASCADE, PRIMARY KEY(alert_id,event_id));
    CREATE INDEX evidence_event ON evidence(event_id);
    CREATE TABLE timeline (id INTEGER PRIMARY KEY, incident_id INTEGER REFERENCES incidents(id),
      alert_id INTEGER REFERENCES alerts(id), ts INTEGER NOT NULL, actor TEXT, note TEXT);
    CREATE TABLE iocs (value TEXT PRIMARY KEY, kind TEXT NOT NULL, description TEXT);
    CREATE TABLE findings (id INTEGER PRIMARY KEY, asset_id INTEGER REFERENCES assets(id),
      cve TEXT, cvss REAL, scanned TEXT, service TEXT, remediation TEXT,
      UNIQUE(asset_id,cve,scanned,service));
    CREATE TABLE notifications (id INTEGER PRIMARY KEY, alert_id INTEGER UNIQUE REFERENCES alerts(id),
      created INTEGER, acknowledged INTEGER DEFAULT 0);
    CREATE TABLE reports (id INTEGER PRIMARY KEY, kind TEXT, actor TEXT, created INTEGER, since INTEGER);
    CREATE TABLE intel_cache (provider TEXT, value TEXT, fetched INTEGER, response TEXT,
      PRIMARY KEY(provider,value));
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """,
    """
    CREATE INDEX events_src_time ON events(src_ip,ts DESC);
    CREATE INDEX events_dst_time ON events(dst_ip,ts DESC);
    CREATE INDEX events_host_time ON events(host,ts DESC);
    CREATE INDEX events_username_time ON events(username,ts DESC);
    CREATE INDEX events_ingested ON events(ingested DESC);
    CREATE INDEX timeline_incident ON timeline(incident_id,ts,id);
    CREATE INDEX timeline_alert ON timeline(alert_id,ts,id);
    CREATE TABLE deliveries (
      notification_id INTEGER REFERENCES notifications(id) ON DELETE CASCADE,
      channel TEXT NOT NULL, attempts INTEGER DEFAULT 0, status TEXT DEFAULT 'pending',
      next_at INTEGER DEFAULT 0, PRIMARY KEY(notification_id,channel)
    );
    """,
    """
    ALTER TABLE findings RENAME TO findings_previous;
    CREATE TABLE findings (id INTEGER PRIMARY KEY, asset_id INTEGER REFERENCES assets(id),
      cve TEXT NOT NULL DEFAULT '', cvss REAL, scanned TEXT, service TEXT, remediation TEXT,
      title TEXT NOT NULL DEFAULT '', UNIQUE(asset_id,cve,scanned,service,title));
    INSERT INTO findings(id,asset_id,cve,cvss,scanned,service,remediation)
      SELECT id,asset_id,coalesce(cve,''),cvss,scanned,service,remediation FROM findings_previous;
    DROP TABLE findings_previous;
    """,
    """
    ALTER TABLE alerts ADD COLUMN rule_hash TEXT;
    """,
    """
    CREATE TABLE saved_views (
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL, page TEXT NOT NULL, filters TEXT NOT NULL,
      created INTEGER NOT NULL, updated INTEGER NOT NULL,
      UNIQUE(user_id,name)
    );
    CREATE INDEX saved_views_user ON saved_views(user_id,updated DESC);
    """,
)


PathLike = Union[str, Path]


def connect(path: PathLike) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def migrate(path: PathLike) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        if conn.execute("PRAGMA user_version").fetchone()[0] > len(MIGRATIONS):
            raise RuntimeError("Database was created by a newer SentinelGuard version")
        for version, sql in enumerate(MIGRATIONS, 1):
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("PRAGMA user_version").fetchone()[0] >= version:
                conn.commit()
                continue
            for statement in sql.split(";"):
                if statement.strip():
                    conn.execute(statement)
            conn.execute(f"PRAGMA user_version={version}")
            conn.commit()
    finally:
        conn.close()


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close(_error: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def backup(source: PathLike, target: PathLike) -> None:
    with Path(target).open("xb"):
        pass
    src = connect(source)
    dst = connect(target)
    try:
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Backup integrity check failed")
    finally:
        dst.close()
        src.close()
