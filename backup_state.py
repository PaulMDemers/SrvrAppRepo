"""Private schedule records shared by the backup job and read-only health checks."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import tempfile

from release_monitor import alert, private_path

STATE = "backup-status.json"
MAINTENANCE = "replica-maintenance.json"
SNAPSHOT = re.compile(r"snapshot-[0-9]{8}T[0-9]{12}Z")
RECIPIENT = re.compile(r"age1[02-9ac-hj-np-z]{58}")
FAILURES = {"backup": "backup-failed", "drill": "restore-drill-failed", "retention": "backup-retention-failed",
            "replication": "backup-replication-failed"}


def snapshot_id(when):
    return when.strftime("snapshot-%Y%m%dT%H%M%S%fZ")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
    sync_directory(path.parent)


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


def replica_receipt(path):
    item = read(path)
    if (not item or item.get("verified") is not True or not SNAPSHOT.fullmatch(str(item.get("id")))
            or not RECIPIENT.fullmatch(str(item.get("recipient")))
            or not re.fullmatch("[a-f0-9]{32}", str(item.get("target")))
            or any(not re.fullmatch("[a-f0-9]{64}", str(item.get(k)))
                   for k in ("sha256", "encrypted_sha256", "publisher_sha256"))
            or type(item.get("encrypted_bytes")) is not int or item["encrypted_bytes"] < 1
            or type(item.get("reserved_generation")) is not int or not 1 <= item["reserved_generation"] <= 2147483647):
        raise ValueError("invalid or unverified replica receipt")
    return item


def maintenance(directory, publisher, replica):
    item = read(directory / MAINTENANCE)
    if item is None:
        return None
    if (item.get("publisher_sha256") != publisher or not replica.get("target")
            or any(item.get(k) != replica[k] for k in ("target", "recipient"))
            or "failure" not in item or item["failure"] not in (None, "verification", "retention")
            or type(item.get("interval_hours")) is not int or not 1 <= item["interval_hours"] <= 87600
            or not isinstance(item.get("active"), list)
            or any(not isinstance(name, str) or not SNAPSHOT.fullmatch(name) for name in item["active"])):
        raise ValueError("invalid replica maintenance record")
    timestamp(item.get("attempted_at"))
    if item.get("verified_at") is not None:
        timestamp(item["verified_at"])
        if (not item["active"] or type(item.get("verified_count")) is not int
                or item["verified_count"] < len(item["active"])):
            raise ValueError("invalid replica verification count")
    elif not item.get("failure"):
        raise ValueError("missing replica verification time")
    return item


def maintenance_health(directory, now, report, replica):
    job = maintenance(directory, report["publisher_sha256"], replica)
    if job is None:
        return
    summary, alerts = report["backup"], report["alerts"]
    if job["failure"]:
        alerts.append(alert("replica-" + job["failure"] + "-failed", "backup"))
    clock_ahead = timestamp(job["attempted_at"]) > now
    if job.get("verified_at"):
        age = now - timestamp(job["verified_at"])
        summary["replica_verification_age_seconds"] = int(age.total_seconds())
        summary["replicas_checked"] = job["verified_count"]
        summary["replicas_retained"] = len(job["active"])
        clock_ahead |= age < timedelta(0)
        if age > timedelta(hours=job["interval_hours"] + 6):
            alerts.append(alert("replica-verification-stale", "backup"))
    if clock_ahead:
        alerts.append(alert("replica-verification-clock-ahead", "backup"))


def load(records, publisher):
    if not private_path(records, directory=True):
        return None
    state = read(records / STATE)
    if state is None:
        return None
    if (state.get("publisher_sha256") != publisher or not isinstance(state.get("destination"), str)
            or state.get("failure") not in (None, *FAILURES)):
        raise ValueError("invalid or mismatched backup state")
    replica = state.get("replication")
    if replica is not None:
        if (not isinstance(replica, dict) or not isinstance(replica.get("directory"), str)
                or not RECIPIENT.fullmatch(str(replica.get("recipient")))
                or not SNAPSHOT.fullmatch(str(replica.get("first")))
                or ("target" in replica and not re.fullmatch("[a-f0-9]{32}", str(replica["target"])))
                or ("latest" in replica and ("target" not in replica
                    or not SNAPSHOT.fullmatch(str(replica["latest"])) or replica["latest"] < replica["first"]))):
            raise ValueError("invalid replication configuration")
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
        replica = state.get("replication")
        if replica:
            summary["replica_id"] = replica.get("latest")
            maintenance_health(records, now, report, replica)
            if replica.get("latest") == current["id"]:
                copy = replica_receipt(records / ("replica-" + current["id"] + ".json"))
                if (any(copy[k] != saved[k] for k in ("id", "publisher_sha256", "sha256", "reserved_generation"))
                        or any(copy[k] != replica.get(k) for k in ("target", "recipient"))):
                    raise ValueError("replica receipt mismatch")
            elif not state.get("failure"):
                alerts.append(alert("backup-replication-pending", "backup", "warning"))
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
