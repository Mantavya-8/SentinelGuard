r"""Repair the proxy sample in the main database.

The first sample import treated proxy_access.log as a generic key=value log,
but it is a Squid native access log with epoch timestamps. This removes that
failed source and its parse errors, then reloads the same 2,000 sampled lines
with the correct parser so web detection rules fire.

    .\.venv\Scripts\python.exe scripts\repair_proxy_import.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

NAME = "sample_proxy_access"

def main():
    from import_sample import COUNT, FOLDER, proxy_entries, sample_lines

    from app import create_app
    from app.db import db
    from app.ingest import ingest

    app = create_app()
    with app.app_context():
        conn = db()
        row = conn.execute("SELECT id FROM sources WHERE name=?", (NAME,)).fetchone()
        if row:
            sid = row[0]
            events = [r[0] for r in conn.execute("SELECT id FROM events WHERE source_id=?", (sid,))]
            if events:
                marks = ",".join("?" for _ in events)
                conn.execute(f"DELETE FROM evidence WHERE event_id IN ({marks})", events)  # nosec B608
                conn.execute(f"DELETE FROM events WHERE id IN ({marks})", events)  # nosec B608
            errors = conn.execute("SELECT count(*) FROM errors WHERE source_id=?", (sid,)).fetchone()[0]
            conn.execute("DELETE FROM errors WHERE source_id=?", (sid,))
            conn.execute("DELETE FROM sources WHERE id=?", (sid,))
            conn.commit()
            print(f"Removed failed source {NAME}: {len(events)} events, {errors} parse errors", flush=True)

        path = FOLDER / "proxy_access.log"
        lines = list(sample_lines(path, COUNT))
        result = ingest(conn, NAME, "web", proxy_entries(lines))
        conn.commit()
        print(f"{path.name}: {result}", flush=True)
        print("Main DB totals:", flush=True)
        for table in ("events", "alerts", "incidents", "iocs", "sources", "errors"):
            print(f"  {table:12} {conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]}", flush=True)


if __name__ == "__main__":
    main()
