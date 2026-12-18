"""Load the small demo pack into an isolated SentinelGuard instance and serve it.

Run from the project root:
    .\\.venv\\Scripts\\python.exe demo_pack\\load_demo.py

Optional overrides:
    SENTINELGUARD_INSTANCE=...   use a different instance directory
    SENTINELGUARD_DEMO_PORT=...  use a different port (default 8083)
    SENTINELGUARD_DEMO_HOST=...  bind host (default 127.0.0.1)

Demo login: demo-admin / DemoAdmin123!
"""
import os
import sys
import threading
from pathlib import Path

from waitress import create_server
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from app.db import db  # noqa: E402
from app.ingest import import_file  # noqa: E402
from app.security import audit  # noqa: E402

PACK = Path(__file__).resolve().parent
INSTANCE = Path(os.getenv("SENTINELGUARD_INSTANCE", ROOT / "instance" / "demo_pack")).resolve()
INSTANCE.mkdir(parents=True, exist_ok=True)
HOST = os.getenv("SENTINELGUARD_DEMO_HOST", "127.0.0.1")
PORT = int(os.getenv("SENTINELGUARD_DEMO_PORT", "8083"))
PASSWORD = "DemoAdmin123!"
KINDS = {"linux_syslog.log": "linux", "web_server_access.log": "web"}

print(
    "\n"
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
    "WARNING: SentinelGuard demo mode uses synthetic data and a fixed demo\n"
    "         credential. Do not use it for production or real telemetry.\n"
    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    flush=True,
)
if HOST not in {"127.0.0.1", "localhost", "::1"}:
    print(
        f"WARNING: Demo is listening on {HOST}; LAN exposure was explicitly enabled.\n"
        "         Restrict access with a firewall and never reuse the demo password.",
        flush=True,
    )

app = create_app({
    "DATABASE": str(INSTANCE / "sentinel.sqlite3"),
    "SECRET_KEY": "demo-pack-secret-key-not-for-production",
})

with app.app_context():
    conn = db()
    if not conn.execute("SELECT 1 FROM users WHERE name='demo-admin'").fetchone():
        conn.execute("INSERT INTO users(name,role,password) VALUES('demo-admin','admin',?)",
                     (generate_password_hash(PASSWORD),))
        audit("cli_user_create", "demo-admin")
    for value, kind, description in (
        ("203.0.113.45", "ip", "Demo flagged address"),
        ("tunnel.malware.example", "domain", "Demo tunneling domain"),
        ("d" * 64, "sha256", "Demo flagged attachment hash"),
    ):
        conn.execute("INSERT OR IGNORE INTO iocs VALUES(?,?,?)", (value, kind, description))
    audit("ioc_update", "demo pack indicators")
    conn.commit()

    for path in sorted(p for p in PACK.iterdir() if p.suffix in (".jsonl", ".log")):
        kind = KINDS.get(path.name, "jsonl")
        with path.open("rb") as stream:
            result = import_file(conn, stream, path.stem, kind)
        print(f"{path.name:32} -> {result}", flush=True)
    conn.commit()

    print("\nDemo summary:", flush=True)
    for table in ("events", "alerts", "incidents", "iocs", "errors", "sources", "notifications"):
        print(f"  {table:14} {conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]}", flush=True)
    print(f"\nOpen http://127.0.0.1:{PORT} and sign in as demo-admin / {PASSWORD}", flush=True)

server = create_server(app, host=HOST, port=PORT, threads=4)
threading.Thread(target=server.run, daemon=True).start()
threading.Event().wait()
