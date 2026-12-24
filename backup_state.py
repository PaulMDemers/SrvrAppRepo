"""Private schedule records shared by the backup job and read-only health checks."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import tempfile

from release_monitor import alert, private_path

STATE = "backup-status.json"
SNAPSHOT = re.compile(r"snapshot-[0-9]{8}T[0-9]{12}Z")
FAILURES = {"backup": "backup-failed", "drill": "restore-drill-failed", "retention": "backup-retention-failed"}


def snapshot_id(when):
    return when.strftime("snapshot-%Y%m%dT%H%M%S%fZ")


def save(path, data):
    private_path(path)
    encoded = (json.dumps(data, sort_keys=True) + "\n").encode()
    if len(encoded) > 1024 * 1024:
        raise ValueError("oversized backup record")
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        candidate = Path(tmp) / "record"
        with candidate.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        candidate.replace(path)


def read(path):
    if not private_path(path):
        return None
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("oversized backup record")
    item = json.loads(path.read_bytes())
    if not isinstance(item, dict) or item.get("schema") != 1:
        raise ValueError("invalid backup record")
    return item


def timestamp(text):
    if not isinstance(text, str):
        raise ValueError("missing backup time")
    when = datetime.fromisoformat(text)
    if when.utcoffset() != timedelta(0):
        raise ValueError("expected UTC backup time")
    return when


def load(records, publisher):
    if not private_path(records, directory=True):
        return None
    state = read(records / STATE)
    if state is None:
        return None
    if (state.get("publisher_sha256") != publisher or not isinstance(state.get("destination"), str)
            or state.get("failure") not in (None, *FAILURES)):
        raise ValueError("invalid or mismatched backup state")
    for key in ("backup", "drill"):
        item = state.get(key)
        if item is None:
            continue
        if not isinstance(item, dict) or not SNAPSHOT.fullmatch(str(item.get("id"))):
            raise ValueError("invalid backup identifier")
        when = timestamp(item.get("timestamp"))
        if key == "backup" and (snapshot_id(when) != item["id"]
                                or type(item.get("reserved_generation")) is not int
                                or not re.fullmatch("[0-9a-f]{64}", str(item.get("sha256")))):
            raise ValueError("invalid backup summary")
    return state


def health(records, now, report, max_backup_hours, max_drill_hours):
    state = load(records, report["publisher_sha256"])
    alerts = report["alerts"]
    if state is None:
        alerts.append(alert("backup-missing", "backup"))
        return
    summary = report["backup"] = dict(failure=state.get("failure"))
    if state.get("failure"):
        alerts.append(alert(FAILURES[state["failure"]], "backup"))
    current, tested = state.get("backup"), state.get("drill")
    if current:
        saved = read(records / (current["id"] + ".json"))
        if (not saved or saved.get("publisher_sha256") != report["publisher_sha256"]
                or any(saved.get(k) != current[k] for k in ("id", "timestamp", "sha256", "reserved_generation"))):
            raise ValueError("backup receipt mismatch")
        if tested and current["id"] != tested["id"] and state.get("failure") != "drill":
            alerts.append(alert("restore-drill-pending", "backup", "warning"))
    for key, code, limit in (("backup", "backup", max_backup_hours), ("drill", "restore-drill", max_drill_hours)):
        item = state.get(key)
        if item is None:
            alerts.append(alert(code + "-missing", "backup"))
            continue
        age = now - timestamp(item["timestamp"])
        summary[key + "_age_seconds"] = int(age.total_seconds())
        summary[key + "_id"] = item["id"]
        if key == "backup":
            summary["reserved_generation"] = item["reserved_generation"]
        if age < timedelta(0):
            alerts.append(alert(code + "-clock-ahead", "backup"))
        elif age > timedelta(hours=limit):
            alerts.append(alert(code + "-stale", "backup"))
