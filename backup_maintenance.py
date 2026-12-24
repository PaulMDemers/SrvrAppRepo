#!/usr/bin/env python3
"""Periodically verify encrypted replicas and optionally retire old off-site copies."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import sys
import time

import backup_replica as replica
import backup_schedule as schedule
import backup_state as records
from release import require
from release_monitor import private_path


@dataclass(frozen=True)
class VerifiedReplica:
    receipt: dict
    captured: datetime
    identity: tuple
    local_receipt: bool


def utcnow():
    return datetime.now(timezone.utc)


def identity(path):
    require(private_path(path), "missing or unsafe replica")
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify(folder, directory, state, previous, now):
    """The trusted directory defines the inventory. Never trust a remote manifest."""
    config = state["replication"]
    require(replica.target(folder) == config["target"], "replica target changed")
    entries = sorted(directory.iterdir())
    require(not any(p.match("retiring-replica-*.json") for p in entries), "interrupted replica removal needs review")
    copies = {}
    for path in entries:
        if not path.match("replica-snapshot-*.json"):
            continue
        saved = records.replica_receipt(path)
        name = saved["id"]
        require(path.name == "replica-" + name + ".json" and config["first"] <= name <= config["latest"]
                and saved["publisher_sha256"] == state["publisher_sha256"]
                and all(saved[k] == config[k] for k in ("target", "recipient")), "foreign replica receipt")
        captured = datetime.strptime(name, "snapshot-%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)
        require(captured <= now, "replica timestamp in the future")
        local = records.read(directory / (name + ".json"))
        if local:
            require(all(saved[k] == v for k, v in replica.binding(local, config).items()),
                    "replica conflicts with local receipt")
            if "coverage" in saved:
                require(saved["coverage"] == {k: local[k] for k in replica.COVERAGE},
                        "replica history conflicts with local receipt")
        if name == state["backup"]["id"]:
            require(local and all(local[k] == state["backup"][k] for k in ("sha256", "timestamp", "reserved_generation")),
                    "current replica conflicts with backup status")
        obj = folder / (name + ".tar.age")
        before = identity(obj)
        replica.checked_copy(folder, saved)
        require(before == identity(obj), "replica changed during verification")
        copies[name] = VerifiedReplica(saved, captured, before, local is not None)
    require(config["latest"] in copies, "missing latest replica receipt")
    # An earlier batch may have committed some retirements before stopping.
    # Only a matching, archived receipt accounts for a missing inventory ID.
    for name in set(previous) - copies.keys():
        archived = directory / ("retired-replica-" + name + ".json")
        require(private_path(archived), "missing replica receipt")
        saved = records.replica_receipt(archived)
        require(saved["id"] == name and saved["publisher_sha256"] == state["publisher_sha256"]
                and all(saved[k] == config[k] for k in ("target", "recipient")), "foreign retired receipt")
    for path in folder.iterdir():
        if not path.name.endswith(".tar.age"):
            continue
        name = path.name.removesuffix(".tar.age")
        if records.SNAPSHOT.fullmatch(name):
            require(name in copies, "replica without independent receipt")
    return copies


def coverage(saved):
    history = saved["coverage"]
    require(isinstance(history, dict) and all(k in history for k in replica.COVERAGE)
            and isinstance(history["stores"], dict), "invalid replica history")
    for store in history["stores"].values():
        require(isinstance(store, dict) and isinstance(store.get("channels"), dict)
                and isinstance(store.get("timestamp_sha256"), dict), "invalid replica store history")
    return dict(history, reserved_generation=saved["reserved_generation"])


def plan(copies, state, keep, min_age_hours, pins, now):
    require(set(pins) <= copies.keys(), "unknown replica pin")
    protected = set(sorted(copies, reverse=True)[:keep]) | set(pins)
    cutoff = now - timedelta(hours=min_age_hours)
    newest = copies[state["replication"]["latest"]].receipt
    candidates = []
    for name, copy in copies.items():
        if copy.local_receipt or name in protected or copy.captured > cutoff:
            continue
        saved = copy.receipt
        # Older receipt formats can be checked but lack the release history
        # needed to authorize removal after local retirement.
        if "coverage" not in saved or "coverage" not in newest:
            continue
        schedule.check_coverage(coverage(saved), coverage(newest))
        candidates.append(name)
    return candidates


def retire(folder, directory, state, copies, candidates):
    config = state["replication"]
    latest = config["latest"]
    require(not state.get("failure") and state["backup"]["id"] == state["drill"]["id"] == latest
            and copies[latest].local_receipt, "latest backup, drill and replication must be healthy")
    local = Path(state["destination"])
    require(private_path(local, directory=True) and private_path(local / latest, directory=True)
            and private_path(local / latest / "publisher", directory=True), "local backup volume unavailable")
    for name, copy in copies.items():
        require(identity(folder / (name + ".tar.age")) == copy.identity, "replica changed before retirement")
    for name in candidates:
        require(not private_path(local / name, directory=True), "local backup still present")
        require(not private_path(directory / ("retired-replica-" + name + ".json")),
                "conflicting retired receipt")
    for name in candidates:
        obj = folder / (name + ".tar.age")
        require(replica.target(folder) == config["target"] and identity(obj) == copies[name].identity,
                "replica changed before removal")
        receipt = directory / ("replica-" + name + ".json")
        pending = directory / ("retiring-" + receipt.name)
        receipt.rename(pending)
        records.sync_directory(directory)
        obj.unlink()
        records.sync_directory(folder)
        pending.rename(directory / ("retired-" + receipt.name))
        records.sync_directory(directory)


def run(folder, directory, *, interval_hours=168, keep=30, min_age_hours=720, pins=(), prune=False, force=False):
    require(1 <= interval_hours <= 87600 and keep >= 1 and 0 <= min_age_hours <= 87600,
            "invalid replica verification interval, count or age")
    require(type(prune) is bool and type(force) is bool, "expected explicit boolean switches")
    require(private_path(directory, directory=True), "expected a private records directory")
    require(not directory.resolve().is_relative_to(folder.resolve())
            and not folder.resolve().is_relative_to(directory.resolve()), "use independent records")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        summary = records.read(directory / records.STATE)
        require(summary and summary.get("publisher_sha256"), "missing backup schedule")
        publisher = summary["publisher_sha256"]
        state = records.load(directory, publisher)
        config = state.get("replication")
        require(config and config.get("latest"), "complete a replica transfer before maintenance")
        job = records.maintenance(directory, publisher, config)
        now = utcnow()
        if job is None:
            job = dict(schema=1, publisher_sha256=publisher, target=config["target"],
                       recipient=config["recipient"], active=[])
        elif records.timestamp(job["attempted_at"]) > now:
            raise ValueError("maintenance timestamp in the future")
        if job.get("verified_at"):
            age = now - records.timestamp(job["verified_at"])
            require(age >= timedelta(0), "verification timestamp in the future")
            if (not force and not job.get("failure") and age < timedelta(hours=interval_hours)
                    and job["interval_hours"] == interval_hours and str(folder.resolve()) == config["directory"]):
                return dict(status="not-due", verified_at=job["verified_at"])
        job.update(attempted_at=now.isoformat(), interval_hours=interval_hours)
        phase = "verification"
        try:
            require(str(folder.resolve()) == config["directory"], "wrong replica directory")
            copies = verify(folder, directory, state, job["active"], now)
            phase = "retention"
            candidates = plan(copies, state, keep, min_age_hours, pins, now)
            removed = candidates if prune else []
            if removed:
                retire(folder, directory, state, copies, candidates)
            job.update(verified_at=now.isoformat(), verified_count=len(copies), failure=None,
                       active=sorted(copies.keys() - set(removed)))
            records.save(directory / records.MAINTENANCE, job)
            return dict(status="completed", verified_at=job["verified_at"], verified_count=len(copies),
                        verified_bytes=sum(copy.receipt["encrypted_bytes"] for copy in copies.values()),
                        candidates=candidates, removed=removed, dry_run=not prune)
        except schedule.ERRORS as error:
            job["failure"] = phase
            records.save(directory / records.MAINTENANCE, job)
            return dict(status="error", phase=phase, error=str(error))
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--interval-hours", type=int, default=168, help="hours between full checks (default 168)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--every-minutes", type=int, help="poll in the foreground")
    mode.add_argument("--force", action="store_true", help="run once even if the last check is recent")
    parser.add_argument("--keep", type=int, default=30, help="minimum replicas to retain (default 30)")
    parser.add_argument("--min-age-hours", type=int, default=720, help="minimum snapshot age (default 720)")
    parser.add_argument("--pin", action="append", default=[], help="protect a replica ID, repeatable")
    parser.add_argument("--prune", action="store_true", help="delete eligible off-site copies after verification")
    args = parser.parse_args()
    if not 1 <= args.interval_hours <= 87600 or args.keep < 1 or not 0 <= args.min_age_hours <= 87600:
        parser.error("use a positive interval and keep count and nonnegative age (up to 87600 hours)")
    if args.every_minutes is not None and not 1 <= args.every_minutes <= 60 * args.interval_hours:
        parser.error("poll interval must be positive and at most the verification interval")
    while True:
        try:
            result = run(args.folder, args.records, interval_hours=args.interval_hours,
                         keep=args.keep, min_age_hours=args.min_age_hours, pins=args.pin,
                         prune=args.prune, force=args.force)
        except schedule.ERRORS as error:
            result = dict(status="error", phase="schedule", error=str(error))
        print(json.dumps(result, sort_keys=True), flush=True)
        if args.every_minutes is None:
            return int(result["status"] == "error")
        time.sleep(60 * args.every_minutes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
