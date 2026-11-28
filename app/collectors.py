import json
import logging
import os
import socket
from pathlib import Path

from .ingest import ingest
from .parsers import parse_line, records

LOG = logging.getLogger(__name__)
MONITOR_FORMATS = {"jsonl", "linux", "web", "text"}


class CompleteLines:
    def __init__(self, file):
        self.file = file
        self.boundary = os.fstat(file.fileno()).st_size
        self.start = file.tell()
        self.offset = self.start

    def readline(self, size):
        remaining = self.boundary - self.file.tell()
        chunk = self.file.readline(min(remaining, size)) if remaining > 0 else b""
        if chunk.endswith(b"\n"):
            self.offset = self.file.tell()
        elif len(chunk) < size or self.file.tell() >= self.boundary:
            self.file.seek(self.offset)
            return b""
        return chunk


def poll(conn):
    listings = conn.execute("SELECT * FROM sources WHERE enabled=1 AND path IS NOT NULL LIMIT 100").fetchall()
    for entry in listings:
        try:
            path = Path(entry["path"])
            if entry["kind"] not in MONITOR_FORMATS or not path.is_file():
                raise ValueError("A monitored source requires a local regular file and line-oriented format")
            with path.open("rb") as file:
                info = os.fstat(file.fileno())
                identity = [info.st_dev, info.st_ino]
                previous = json.loads(entry["cursor"] or "{}")
                offset = previous.get("offset", 0)
                if identity != previous.get("identity") or offset > info.st_size:
                    offset = 0
                elif offset:
                    file.seek(max(0, offset - 64))
                    if file.read(min(offset, 64)).hex() != previous.get("tail"):
                        offset = 0
                file.seek(offset)
                stream = CompleteLines(file)

                def checkpoint():
                    file.seek(max(0, stream.offset - 64))
                    return json.dumps(dict(identity=identity, offset=stream.offset,
                                           tail=file.read(min(stream.offset, 64)).hex()))

                if stream.boundary > offset:
                    ingest(conn, entry["name"], entry["kind"], records(stream, entry["kind"], 500), checkpoint)
        except (OSError, ValueError) as error:
            with conn:
                conn.execute("UPDATE sources SET error=? WHERE id=?", (str(error)[:250], entry["id"]))


def open_syslog(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        listener.bind(("127.0.0.1", port))
        listener.setblocking(False)
        return listener
    except OSError:
        listener.close()
        raise


def poll_syslog(conn, listener):
    rows = []
    for index in range(100):
        try:
            payload = listener.recv(65507)
        except BlockingIOError:
            break
        try:
            if len(payload) > 16384:
                raise ValueError("Syslog datagram exceeds 16 KiB")
            raw = payload.decode("utf-8").rstrip("\r\n")
            if not raw:
                raise ValueError("Empty syslog datagram")
            rows.append((index + 1, parse_line(raw, "linux"), raw, None))
        except ValueError as error:
            rows.append((index + 1, None, "", str(error)[:250]))
    if rows:
        ingest(conn, "udp:localhost", "linux", rows)
