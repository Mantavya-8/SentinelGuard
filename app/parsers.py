import csv
import ipaddress
import json
import re
import time
from datetime import UTC, datetime
from urllib.parse import unquote

from defusedxml.ElementTree import iterparse

MAX_LINE = 65536
FORMATS = ("jsonl", "csv", "xml", "linux", "web", "text")
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]+) [^"]+" (\d{3}) ')
SSH = re.compile(r'(Failed password|Accepted \S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)')
SYSLOG = re.compile(r'^(?:<\d+>)?(?:([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)|(\d{4}-\d\d-\d\dT\S+))\s+(\S+)')
WINDOWS = {
    "4624": ("auth", "login", "success"), "4625": ("auth", "login", "failure"),
    "1102": ("windows", "log_clear", ""), "4720": ("windows", "account_create", ""),
    "4726": ("windows", "account_delete", ""), "4728": ("windows", "group_add", ""),
    "4732": ("windows", "group_add", ""), "4698": ("windows", "task_create", ""),
    "4702": ("windows", "task_update", ""), "7045": ("windows", "service_install", ""),
    "4697": ("windows", "service_install", ""), "4719": ("windows", "audit_change", ""),
    "4104": ("windows", "powershell", ""), "4688": ("windows", "process_create", ""),
    "4740": ("windows", "account_lock", ""), "4724": ("windows", "password_reset", ""),
    "4616": ("windows", "time_change", ""), "1100": ("windows", "log_shutdown", ""),
}


def clock(value, fallback):
    if value is None or value == "":
        return fallback
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        stamp = int(value)
    else:
        value = str(value)
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        stamp = int(dt.replace(tzinfo=UTC).timestamp() if dt.tzinfo is None else dt.timestamp())
    if not 0 <= stamp <= 253402300799:
        raise ValueError("Timestamp is outside supported range")
    return stamp


def ip(value):
    if value in (None, "", "-"):
        return None
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def normalize(record, raw, now=None):
    if not isinstance(record, dict):
        raise ValueError("Expected an object")
    now = int(time.time()) if now is None else now
    code = str(record.get("event_code") or record.get("Id") or record.get("EventID") or "")
    category, action, outcome = WINDOWS.get(code, ("generic", "observed", ""))
    host = record.get("host") or record.get("MachineName") or record.get("Computer")
    result = {
        "ts": clock(record.get("ts", record.get("timestamp", record.get("TimeCreated"))), now),
        "ingested": now, "host": str(host).strip().lower()[:255] if host else None,
        "username": record.get("username") or record.get("TargetUserName") or record.get("SubjectUserName"),
        "src_ip": ip(record.get("src_ip", record.get("IpAddress"))),
        "dst_ip": ip(record.get("dst_ip", record.get("DestinationIp"))),
        "event_code": code[:64], "category": str(record.get("category", category))[:40],
        "action": str(record.get("action", action))[:40], "outcome": str(record.get("outcome", outcome))[:40],
        "severity": str(record.get("severity", "info"))[:20],
        "message": str(record.get("message") or record.get("Message") or raw)[:8192],
        "process": record.get("process") or record.get("NewProcessName") or record.get("Image"),
        "parent": record.get("parent") or record.get("ParentProcessName"),
        "data": json.dumps(record, ensure_ascii=True, allow_nan=False), "raw": raw,
    }
    for name in ("username", "process", "parent"):
        if result[name] is not None:
            result[name] = str(result[name])[:512]
    for name in ("host", "username", "process", "parent", "event_code", "category", "action",
                 "outcome", "severity", "message", "raw"):
        if result[name] is not None:
            result[name].encode("utf-8")
    for name, alias, maximum in (("src_port", "IpPort", 65535), ("dst_port", "DestinationPort", 65535),
                                  ("pid", "ProcessId", 2**32 - 1)):
        value = record.get(name, record.get(alias))
        try:
            value = int(value, 16 if value.startswith("0x") else 10) if isinstance(value, str) else int(value)
        except (ValueError, TypeError, OverflowError):
            value = -1
        result[name] = value if 0 <= value <= maximum else None
    return result


def parse_line(line, kind):
    if kind == "jsonl":
        return json.loads(line)
    match = WEB.match(line) if kind == "web" else None
    if match:
        address, stamp, method, target, status = match.groups()
        return dict(src_ip=address, timestamp=stamp, action="http_request", category="web",
                    event_code=status, method=method, target=unquote(target), message=unquote(line))
    if kind == "web":
        if "[error]" in line or "[warn]" in line or "[notice]" in line:
            return dict(category="web", action="web_error", message=line)
        raise ValueError("Unrecognized web log")
    if kind == "linux":
        prefix = SYSLOG.match(line)
        record = dict(category="linux", message=line)
        if prefix:
            traditional, iso, host = prefix.groups()
            current = datetime.now(UTC)
            if traditional:
                elapsed = datetime.strptime(f"{current.year} {traditional}", "%Y %b %d %H:%M:%S")
                candidate = elapsed.replace(tzinfo=UTC)
                if candidate.timestamp() > current.timestamp() + 86400:
                    candidate = candidate.replace(year=current.year - 1)
                record["ts"] = candidate.isoformat()
            else:
                record["ts"] = iso
            record["host"] = host
        match = SSH.search(line)
        if match:
            action, user, address, port = match.groups()
            record.update(category="auth", channel="ssh", action="login", username=user,
                          src_ip=address, src_port=port,
                          outcome="failure" if action.startswith("Failed") else "success")
        elif "sudo:" in line:
            record.update(action="sudo", outcome="failure" if "incorrect password" in line
                          or "NOT in sudoers" in line else "success" if "COMMAND=" in line else "unknown")
        elif any(tag in line for tag in ("useradd", "userdel", "usermod")):
            record.update(action="account_change")
        return record
    return {"message": line}


def records(stream, kind, maximum=None):
    if kind == "xml":
        try:
            stack = []
            count = 0
            for phase, node in iterparse(stream, events=("start", "end"), forbid_dtd=True):
                if phase == "start":
                    stack.append(node)
                    if len(stack) > 32:
                        raise ValueError("XML nesting limit exceeded")
                    continue
                if node.tag.split("}")[-1] == "Event":
                    count += 1
                    record = {}
                    for elem in node.iter():
                        key = elem.tag.split("}")[-1]
                        if key == "Data":
                            key = elem.get("Name", "Data")
                        record[key] = elem.get("SystemTime", elem.text or "")
                    raw = json.dumps(record)
                    yield count, record, raw, None
                    if len(stack) > 1:
                        stack[-2].remove(node)
                    if maximum and count >= maximum:
                        return
                stack.pop()
            if count == 0:
                yield 1, None, "", "No Windows Event elements"
        except (SyntaxError, ValueError) as error:
            yield 0, None, "", str(error)
        return
    fieldnames = None
    number = 0
    while maximum is None or number < maximum:
        chunk = stream.readline(MAX_LINE + 1)
        if not chunk:
            break
        number += 1
        if len(chunk) > MAX_LINE:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(MAX_LINE + 1)
            yield number, None, "", "Record exceeds 64 KiB"
            continue
        line = chunk.decode("utf-8-sig" if number == 1 else "utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            if kind == "csv":
                values = next(csv.reader([line], strict=True))
                if fieldnames is None:
                    if len(set(values)) != len(values) or not all(values):
                        raise ValueError("Invalid CSV header")
                    fieldnames = values
                    continue
                if len(values) != len(fieldnames):
                    raise ValueError("CSV column count does not match header")
                obj = dict(zip(fieldnames, values))
            else:
                obj = parse_line(line, kind)
        except (ValueError, RecursionError, csv.Error) as error:
            yield number, None, line[:500], str(error)
            continue
        yield number, obj, line, None
