"""Private, per-store renewal records and local alert transitions."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import stat
import tempfile

MAX_LOG_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 64 * 1024
DIRECTORY = ".monitor"


def alert(code, subject, severity="error"):
    return dict(code=code, subject=subject, severity=severity)


def status(alerts):
    if any(item["severity"] == "error" for item in alerts):
        return "error"
    return "warning" if alerts else "ok"


def operations(results):
    # Never copy exception messages, arbitrary paths or archive data into a log.
    fields = ("status", "reason", "generation", "previous_generation", "expires", "bytes")
    summary = {}
    for name, result in results.items():
        summary[name] = {key: result[key] for key in fields if key in result}
        if name == "gc":
            for key in ("candidates", "removed", "pending"):
                if key in result:
                    summary[name][key] = len(result[key])
    return summary


def transitions(previous, current):
    # An escalating condition is one incident, not a recovery and a new failure.
    family = {"metadata-expired": "metadata-expiring", "free-space-reserve": "low-free-space",
              "store-limit": "near-store-limit"}

    def index(items):
        return {(a["subject"], family.get(a["code"], a["code"])): a for a in items}

    before, after = index(previous), index(current)
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old != new:
            event = "opened" if old is None else "resolved" if new is None else "changed"
            changes.append(dict(transition=event, subject=key[0], code=(new or old)["code"],
                                severity=new["severity"] if new else "ok",
                                previous_severity=old["severity"] if old else None))
    return changes


def private_path(path, directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not valid or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f"expected a private monitoring path: {path.name}")
    return True


def latest(store):
    folder = store / DIRECTORY
    path = folder / "latest.json"
    if not private_path(folder, directory=True) or not private_path(path):
        return None
    if path.stat().st_size > MAX_RECORD_BYTES:
        raise ValueError("oversized monitoring record")
    item = json.loads(path.read_bytes())
    if (not isinstance(item, dict) or item.get("schema") != 1 or item.get("event") != "renewal-pass"
            or item.get("status") not in ("ok", "warning", "error")
            or not isinstance(item.get("timestamp"), str)
            or datetime.fromisoformat(item["timestamp"]).tzinfo is None
            or not isinstance(item.get("alerts"), list)
            or any(not isinstance(a, dict) or a.get("severity") not in ("warning", "error")
                   or not isinstance(a.get("code"), str) or not isinstance(a.get("subject"), str)
                   for a in item["alerts"])):
        raise ValueError("invalid monitoring record")
    return item


def heartbeat(store, now, max_age, report):
    previous = latest(store)
    if previous is None:
        report["alerts"].append(alert("worker-missing", "worker"))
        return
    timestamp = datetime.fromisoformat(previous["timestamp"])
    age = now - timestamp
    report["worker"] = dict(timestamp=previous["timestamp"], age_seconds=int(age.total_seconds()),
                            status=previous["status"])
    if age < timedelta(0):
        report["alerts"].append(alert("worker-clock-ahead", "worker"))
    elif age > timedelta(minutes=max_age):
        report["alerts"].append(alert("worker-stale", "worker"))
    if previous["status"] == "error":
        report["alerts"].append(alert("last-pass-failed", "worker"))


def record(store, report):
    """Serialize under the store lock. Update the heartbeat only after writing the log."""
    folder = store / DIRECTORY
    folder.mkdir(mode=0o700, exist_ok=True)
    previous = latest(store)
    prior = previous["alerts"] if previous else []
    # Skipping the collector cannot demonstrate recovery from its last failure.
    gc = report["operations"].get("gc")
    failed = alert("collection-failed", "gc")
    if failed in prior and (gc is None or gc["status"] == "skipped"):
        report["alerts"].append(failed)
        report["status"] = "error"
    changes = transitions(prior, report["alerts"])
    event = dict(report, transitions=changes)
    data = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(data) > MAX_RECORD_BYTES:
        raise ValueError("oversized monitoring record")
    path = folder / "events.jsonl"
    rotate = False
    if private_path(path) and path.stat().st_size:
        # Preserve a truncated last record separately after an interrupted append.
        with path.open("rb") as stream:
            stream.seek(-1, os.SEEK_END)
            rotate = stream.read(1) != b"\n" or stream.tell() + len(data) > MAX_LOG_BYTES
    if rotate:
        backup = folder / "events.jsonl.1"
        private_path(backup)
        path.replace(backup)
    flags = os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "ab") as log:
        log.write(data)
        log.flush()
        os.fsync(log.fileno())
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        candidate = Path(tmp) / "latest"
        with os.fdopen(os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            output.write(data)
        candidate.replace(folder / "latest.json")
    return changes
