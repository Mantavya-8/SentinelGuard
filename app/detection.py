import hashlib
import json
import logging
from functools import lru_cache
from pathlib import Path

import regex
import yaml

FIELDS = {"event_code", "username", "message", "process", "outcome", "night", "action", "src_ip",
          "dst_ip", "host", "target", "method", "category", "dst_port", "src_port", "severity"}
GROUPS = {"src_ip", "username", "host", "asset_id", "dst_ip"}
SEVERITIES = ("low", "medium", "high", "critical")
LOG = logging.getLogger(__name__)


def validate(rule):
    if not isinstance(rule, dict) or not regex.fullmatch(r"[a-z0-9-]{1,64}", str(rule.get("id", ""))):
        raise ValueError("Invalid rule ID")
    if rule.get("field") not in FIELDS or rule.get("op") not in ("eq", "regex", "gte"):
        raise ValueError("Invalid rule field or operator")
    if rule.get("group") not in GROUPS or rule.get("severity") not in SEVERITIES:
        raise ValueError("Invalid group or severity")
    for field, minimum, maximum in (("version", 1, 9999), ("confidence", 0, 100),
                                     ("window", 1, 86400), ("threshold", 1, 100)):
        if type(rule.get(field)) is not int or not minimum <= rule[field] <= maximum:
            raise ValueError("Invalid " + field)
    for field in ("title", "source", "value", "technique", "false_positive"):
        if not isinstance(rule.get(field), str) or len(rule[field]) > 256:
            raise ValueError("Invalid " + field)
    if rule["technique"] and not regex.fullmatch(r"T\d{4}(\.\d{3})?", rule["technique"]):
        raise ValueError("Invalid technique")
    if rule["op"] == "regex":
        try:
            pattern(rule["value"])
        except regex.error as error:
            raise ValueError("Invalid regular expression") from error
    if rule["op"] == "gte":
        int(rule["value"])
    exceptions = rule.get("exceptions", [])
    if not isinstance(exceptions, list) or len(exceptions) > 20 or any(
        not isinstance(item, dict) or not item or any(
            field not in FIELDS or not isinstance(value, str) or len(value) > 256
            for field, value in item.items()) for item in exceptions
    ):
        raise ValueError("Invalid exceptions")
    return rule


def rule_hash(rule):
    canonical = json.dumps(rule, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@lru_cache(maxsize=256)
def pattern(value):
    return regex.compile(value, regex.IGNORECASE)


@lru_cache(maxsize=1)
def defaults():
    path = Path(__file__).resolve().parents[1] / "rules" / "default.yaml"
    return {rule["id"]: validate(rule) for rule in yaml.safe_load(path.read_text(encoding="utf-8"))}


def rules(conn, enabled_only=True):
    ruleset = dict(defaults())
    for row in conn.execute("SELECT * FROM rules"):
        if row["body"]:
            try:
                candidate = validate(json.loads(row["body"]))
            except (ValueError, TypeError, RecursionError) as error:
                raise ValueError(f"Invalid rule override: {row['id']}") from error
            if candidate["id"] != row["id"]:
                raise ValueError(f"Invalid rule override: {row['id']}")
            ruleset[row["id"]] = candidate
        if enabled_only and not row["enabled"]:
            ruleset.pop(row["id"], None)
    return ruleset


def matches(rule, event, data):
    source = rule["source"]
    if source == "windows":
        if event["event_code"] not in WINDOWS_EVENT_CODES:
            return False
    elif source == "ssh":
        if data.get("channel") != "ssh":
            return False
    elif source not in (event["category"], event["action"]):
        return False
    if rule["id"] in {"night-login", "privileged-login"} and event["outcome"] != "success":
        return False
    if rule["id"].startswith("linux-sudo") and event["action"] != "sudo":
        return False
    for exception in rule.get("exceptions", ()):
        if all(str(event.get(field, data.get(field))) == value for field, value in exception.items()):
            return False
    field = rule["field"]
    value = ("true" if event["ts"] % 86400 < 18000 else "false") if field == "night" else str(
        event.get(field, data.get(field, "")))
    if rule["op"] == "regex":
        try:
            return pattern(rule["value"]).search(value[:8192], timeout=0.005) is not None
        except TimeoutError:
            LOG.warning("Detection pattern timed out for rule %s", rule["id"])
            return False
    if rule["op"] == "gte":
        try:
            return int(value) >= int(rule["value"])
        except ValueError:
            return False
    return value == rule["value"]


WINDOWS_EVENT_CODES = {
    "4624", "4625", "1102", "4720", "4726", "4728", "4732", "4698", "4702",
    "7045", "4697", "4719", "4104", "4688", "4740", "4724", "4616", "1100",
}
