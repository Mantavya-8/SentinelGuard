import hashlib
import json
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from .correlation import analyze
from .detection import rules
from .parsers import normalize, records

BATCH = 200


def source(conn: sqlite3.Connection, name: str, kind: str) -> int:
    conn.execute("INSERT OR IGNORE INTO sources(name,kind) VALUES(?,?)", (name, kind))
    row = conn.execute("SELECT * FROM sources WHERE name=?", (name,)).fetchone()
    if not row["enabled"] or row["kind"] != kind:
        raise ValueError("Source disabled or configured with a different format")
    return row["id"]


def ingest(
    conn: sqlite3.Connection,
    name: str,
    kind: str,
    entries: Iterable[tuple[int, dict[str, Any] | None, str, str | None]],
    checkpoint: Callable[[], str] | None = None,
) -> dict[str, int]:
    counts = dict(accepted=0, duplicates=0, errors=0)
    active = rules(conn)
    with conn:
        source_id = source(conn, name, kind)
        now = int(time.time())
        last_error = None
        for offset, (line, record, raw, error) in enumerate(entries, 1):
            try:
                if error:
                    raise ValueError(error)
                event = normalize(record, raw, now)
            except (ValueError, OverflowError, RecursionError, OSError) as problem:
                counts["errors"] += 1
                last_error = str(problem)[:250]
                conn.execute("INSERT INTO errors(source_id,ts,line,reason,excerpt) VALUES(?,?,?,?,?)",
                             (source_id, now, line, last_error, raw[:500]))
            else:
                fingerprint = hashlib.sha256(json.dumps(
                    [name, record], sort_keys=True, ensure_ascii=True).encode()).hexdigest()
                if conn.execute("SELECT 1 FROM events WHERE fingerprint=?", (fingerprint,)).fetchone():
                    counts["duplicates"] += 1
                else:
                    asset = None
                    if event["host"]:
                        asset = conn.execute(
                            """INSERT INTO assets(hostname,first_seen,last_seen) VALUES(?,?,?)
                               ON CONFLICT(hostname) DO UPDATE SET first_seen=min(first_seen,excluded.first_seen),
                               last_seen=max(last_seen,excluded.last_seen) RETURNING id""",
                            (event["host"], event["ts"], event["ts"])).fetchone()[0]
                    event.update(fingerprint=fingerprint, asset_id=asset, source_id=source_id)
                    columns = ",".join(event)
                    placeholders = ",".join("?" for _ in event)
                    # normalize() returns fixed keys. Values are bound parameters.
                    event["id"] = conn.execute(f"INSERT INTO events({columns}) VALUES({placeholders})",  # nosec B608
                                               tuple(event.values())).lastrowid
                    counts["accepted"] += 1
                    analyze(conn, event, active)
            if offset % BATCH == 0 and checkpoint is None:
                conn.commit()
        conn.execute("UPDATE sources SET last_seen=?,error=?,cursor=coalesce(?,cursor) WHERE id=?",
                     (now, last_error, checkpoint() if checkpoint else None, source_id))
    return counts


def import_file(conn: sqlite3.Connection, stream: Any, name: str, kind: str) -> dict[str, int]:
    return ingest(conn, name, kind, records(stream, kind))


def remote_records(items: Iterable[dict[str, Any]]) -> Iterator[
    tuple[int, dict[str, Any] | None, str, str | None]
]:
    for index, item in enumerate(items, 1):
        try:
            raw = json.dumps(item, allow_nan=False)
        except (ValueError, RecursionError):
            yield index, None, "", "Invalid JSON record"
            continue
        if len(raw) > 65536:
            yield index, None, "", "Record exceeds 64 KiB"
        else:
            yield index, item, raw, None
