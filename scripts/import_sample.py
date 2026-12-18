r"""Import a fast, evenly-spread sample of the real Logs Files into the current DB.

Each of the 12 unique raw log files contributes SENTINELGUARD_SAMPLE records
(default 2000). The 17 .zip files are duplicate compressed copies of these raw
files, so they are intentionally skipped. Imports use the `sample_` source
prefix, making the added data easy to identify and safe to re-run.

    .\.venv\Scripts\python.exe scripts\import_sample.py
"""
import io
import json
import os
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

FOLDER = Path(os.getenv("SENTINELGUARD_LOG_DIR", ROOT / "Logs Files"))
COUNT = int(os.getenv("SENTINELGUARD_SAMPLE", "2000"))
PREFIX = "sample_"
STREAM_KINDS = {"linux_syslog.log": "linux", "web_server_access.log": "web"}

ALIASES = (
    ("source_ip", "src_ip"), ("client_ip", "src_ip"), ("x_originating_ip", "src_ip"),
    ("IpAddress", "src_ip"), ("event_id", "event_code"), ("Id", "event_code"),
    ("EventID", "event_code"), ("user", "username"), ("dst", "dst_ip"),
)
TIMESTAMP = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{10}(?:\.\d+)?)\s+")
KEY_VALUE = re.compile(r"""([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)""")
SQUID = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?)\s+(?P<elapsed>\d+)\s+(?P<src>\S+)\s+"
    r"(?P<result>\S+)\s+(?P<size>\d+)\s+(?P<method>[A-Z]+)\s+(?P<rest>.*)$")


def rename(record):
    for old, new in ALIASES:
        if old in record and new not in record:
            record[new] = record.pop(old)
    return record


def sample_lines(path, count):
    """Pick evenly spaced whole lines without reading the whole file."""
    size = path.stat().st_size
    if not size:
        return
    step = size / count
    seen = set()
    with path.open("rb") as stream:
        for index in range(count):
            position = min(size - 1, int(index * step))
            stream.seek(position)
            if position:
                stream.readline()
            line = stream.readline()
            if line and hash(line) not in seen:
                seen.add(hash(line))
                yield line


def timestamp(value):
    value = value.strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", value):
        return value
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment.isoformat()


def key_value_entries(lines):
    for number, raw in enumerate(lines, 1):
        line = raw.decode("utf-8", "replace").strip()
        if not line or line.startswith("#"):
            continue
        record = {}
        matched = TIMESTAMP.match(line)
        if matched:
            stamp = timestamp(matched.group("ts"))
            if stamp:
                record["timestamp"] = stamp
            line = line[matched.end():]
        for key, value in KEY_VALUE.findall(line):
            record[key] = value.strip("\"'")
        if not record:
            record = {"message": line}
        record.setdefault("message", line[:8000])
        raw_text = raw.decode("utf-8", "replace").strip()
        yield number, rename(record), raw_text, None


def json_entries(lines):
    for number, raw in enumerate(lines, 1):
        text = raw.decode("utf-8", "replace").strip()
        try:
            record = json.loads(text)
        except ValueError:
            yield number, None, text[:500], "Invalid JSON"
            continue
        if not isinstance(record, dict):
            yield number, None, text[:500], "Expected a JSON object"
            continue
        yield number, rename(record), text, None


def proxy_entries(lines):
    """Parse Squid native access-log lines (epoch timestamp, elapsed, client,
    result, bytes, method, URL, ident, hierarchy, content type, [user agent])."""
    for number, raw in enumerate(lines, 1):
        text = raw.decode("utf-8", "replace").strip()
        match = SQUID.match(text)
        if not match:
            yield number, None, text[:500], "Unrecognized Squid access log line"
            continue
        parts = match.groupdict()
        rest = re.sub(r'\s+"[^"]*"\s*$', "", parts.pop("rest")).strip()
        tokens = rest.split()
        if len(tokens) < 3 or "/" not in tokens[-2]:
            yield number, None, text[:500], "Unrecognized Squid fields"
            continue
        identity, hierarchy, content_type = tokens[-3:]
        url = " ".join(tokens[:-3])
        result = parts["result"]
        if "/" in result:
            code, status = result.split("/", 1)
        else:
            code, status = hierarchy.split("/", 1)[0], result
        parsed = urlsplit(url)
        target = unquote(parsed.path or "/")
        if parsed.query:
            target += "?" + unquote(parsed.query)
        try:
            stamp = datetime.fromtimestamp(float(parts["ts"]), UTC).isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError, OSError):
            yield number, None, text[:500], "Invalid timestamp"
            continue
        severity = ("high" if status.isdigit() and int(status) >= 500 else
                    "medium" if status.isdigit() and int(status) >= 400 or parts["method"] in ("CONNECT", "TRACE")
                    else "info")
        record = dict(timestamp=stamp, category="web", action="http_request",
                      src_ip=parts["src"], method=parts["method"], target=target,
                      event_code=status, severity=severity,
                      outcome="denied" if "DENIED" in hierarchy.upper() else "allowed",
                      username=identity if identity != "-" else None,
                      hierarchy=code, bytes=int(parts["size"]), elapsed_ms=int(parts["elapsed"]),
                      content_type=content_type, url=url[:2000], message=text[:8000])
        yield number, record, text, None


def main():
    from app import create_app
    from app.db import db
    from app.ingest import import_file, ingest

    app = create_app()
    started = time.perf_counter()
    files = sorted(p for p in FOLDER.iterdir()
                   if p.is_file() and p.suffix.lower() in (".jsonl", ".log"))
    print(f"Importing {COUNT} records from each of {len(files)} raw files into "
          f"{app.config['DATABASE']}", flush=True)
    with app.app_context():
        conn = db()
        for path in files:
            name = PREFIX + path.stem
            lines = list(sample_lines(path, COUNT))
            if path.name == "proxy_access.log":
                result = ingest(conn, name, "web", proxy_entries(lines))
            elif path.name in STREAM_KINDS:
                stream = io.BytesIO(b"".join(lines))
                result = import_file(conn, stream, name, STREAM_KINDS[path.name])
            elif path.suffix.lower() == ".jsonl":
                result = ingest(conn, name, "jsonl", json_entries(lines))
            else:
                result = ingest(conn, name, "jsonl", key_value_entries(lines))
            conn.commit()
            print(f"{path.name:32} -> {result}", flush=True)
        print("\nMain DB totals:", flush=True)
        for table in ("events", "alerts", "incidents", "iocs", "sources", "errors"):
            print(f"  {table:12} {conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]}", flush=True)
    print(f"\nDone in {time.perf_counter() - started:.1f}s", flush=True)


if __name__ == "__main__":
    main()
