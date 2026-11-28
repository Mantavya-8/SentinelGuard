import json
import platform
import tempfile
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

from app.correlation import analyze
from app.db import connect, migrate
from app.ingest import ingest, remote_records
from app.web import dashboard_data


def measure(count):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "benchmark.sqlite3"
        migrate(path)
        conn = connect(path)
        now = int(time.time())
        detection_seconds = 0.0

        def timing(*args):
            nonlocal detection_seconds
            started = time.perf_counter()
            analyze(*args)
            detection_seconds += time.perf_counter() - started

        tracemalloc.start()
        started = time.perf_counter()
        with patch("app.ingest.analyze", timing):
            result = ingest(conn, "benchmark", "jsonl", remote_records(
                {"ts": now - index % 3600, "host": f"synthetic-{index % 200}", "sequence": index,
                 "event_code": 1102 if index % 200 == 0 else 4624, "src_ip": "192.0.2.20"}
                for index in range(count)))
        duration = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        started = time.perf_counter()
        summary = dashboard_data(conn, 24)
        dashboard_ms = round((time.perf_counter() - started) * 1000, 2)
        started = time.perf_counter()
        conn.execute("SELECT id,host,message FROM events WHERE ts>=? AND instr(host,?) "
                     "ORDER BY ts DESC LIMIT 50", (now-86400, "synthetic-12")).fetchall()
        search_ms = round((time.perf_counter() - started) * 1000, 2)
        conn.close()
        return {"accepted": result["accepted"], "seconds_with_detection": round(duration, 2),
                "detection_seconds": round(detection_seconds, 2),
                "events_per_second": round(count / duration), "dashboard_query_ms": dashboard_ms,
                "search_query_ms": search_ms, "database_bytes": path.stat().st_size,
                "peak_traced_python_bytes": peak, "dashboard_events": summary["total"]}


if __name__ == "__main__":
    print(json.dumps({"environment": platform.platform(), "python": platform.python_version(),
                      "results": [measure(10_000), measure(100_000)]}, indent=2))
