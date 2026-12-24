#!/usr/bin/env python3
"""Capture and rehearse publisher backups on a persistent schedule."""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import time

import backup
import backup_replica
import backup_state as records
import publisher_feed as feeds
import release
from release import require
from release_monitor import private_path

ERRORS = (*release.RELEASE_ERRORS, KeyError, TypeError, tarfile.TarError)


def utcnow():
    return datetime.now(timezone.utc)


def receipt(directory, name, publisher):
    item = records.read(directory / (name + ".json"))
    require(item and item.get("id") == name and item.get("publisher_sha256") == publisher
            and records.snapshot_id(records.timestamp(item.get("timestamp"))) == name,
            "missing or mismatched backup receipt")
    return item


def check_coverage(older, latest):
    """Never retire a recovery point in favor of one missing its published history."""
    records.check_publisher_history(older, latest)
    require(older["bootstrap_root_sha256"] == latest["bootstrap_root_sha256"]
            and older["scope"] == latest["scope"], "different publisher trust history")
    require(older["reserved_generation"] <= latest["reserved_generation"]
            and older["generation"] <= latest["generation"]
            and older["root_version"] <= latest["root_version"], "older replacement backup")
    if older["generation"] == latest["generation"]:
        require(older["working_timestamp_sha256"] == latest["working_timestamp_sha256"],
                "conflicting working timestamp")
    if older["root_version"] == latest["root_version"]:
        require(older["root_sha256"] == latest["root_sha256"], "conflicting root fingerprint")
    for name, store in older["stores"].items():
        require(name in latest["stores"], f"replacement backup omits {name}")
        replacement = latest["stores"][name]
        for channel, generation in store["channels"].items():
            current = replacement["channels"].get(channel, 0)
            require(current >= generation, f"missing or stale replacement for {name}/{channel}")
            if current == generation:
                require(store["timestamp_sha256"][channel] == replacement["timestamp_sha256"][channel],
                        f"conflicting timestamp for {name}/{channel}")


def retention(destination, directory, publisher, latest, *, keep, min_age_hours, pins, prune,
              replica_dir=None, replication=None):
    """Only a successfully drilled copy with an independent matching receipt can retire."""
    now = utcnow()
    successful = {}
    for path in directory.glob("snapshot-*.json"):
        name = path.stem
        require(records.SNAPSHOT.fullmatch(name), "invalid backup receipt name")
        item = receipt(directory, name, publisher)
        if item.get("drilled_at"):
            require(records.timestamp(item["drilled_at"]) <= now, "restore drill timestamp in the future")
            successful[name] = item
    require(latest in successful and max(successful) == latest, "unexpected latest drilled backup")
    require(set(pins) <= successful.keys(), "unknown or undrilled backup pin")
    protected = set(sorted(successful, reverse=True)[:keep]) | set(pins)
    cutoff = now - timedelta(hours=min_age_hours)
    candidates = sorted(name for name, item in successful.items()
                        if name not in protected and records.timestamp(item["timestamp"]) <= cutoff)
    require(not any(destination.glob(".retiring-snapshot-*")), "interrupted retirement needs review")
    for name in candidates:
        check_coverage(successful[name], successful[latest])
    if prune:
        # Missing retained copies must not count toward the requested minimum.
        for name in successful:
            path = destination / name
            require(private_path(path, directory=True) and private_path(path / "publisher", directory=True),
                    f"missing drilled backup {name}")
        # Validate all candidates before touching any of them. Never glob-delete
        # a backup directory or take its own copy of a digest as authority.
        for name in candidates:
            path = destination / name
            release.exact_tree(path, {"publisher"})
            require(backup.inventory(path / "publisher")["sha256"] == successful[name]["sha256"],
                    f"changed retention candidate {name}")
            if replication and name >= replication["first"]:
                backup_replica.check_stored(replica_dir, replication, directory, successful[name], full=True)
        for name in candidates:
            path = destination / name
            retired = destination / (".retiring-" + name)
            require(not retired.exists() and not retired.is_symlink(), "interrupted retirement needs review")
            path.rename(retired)
            shutil.rmtree(retired)
            (directory / (name + ".json")).unlink()
    return dict(candidates=candidates, removed=candidates if prune else [], dry_run=not prune)


def replicate(state, folder, directory, destination, scratch, latest):
    config = state["replication"]
    marker = backup_replica.target(folder)
    require(config.setdefault("target", marker) == marker, "replica target changed")
    records.save(directory / records.STATE, state)
    # Copy the newest first, then catch up any drills missed during an outage.
    newest = latest["id"]
    backup_replica.transfer(destination / newest, latest, folder, config, directory, scratch)
    for path in sorted(directory.glob("snapshot-*.json"), reverse=True):
        name = path.stem
        if name < config["first"] or name == newest or name <= config.get("latest", ""):
            continue
        require(records.SNAPSHOT.fullmatch(name) and name < newest, "unexpected backup receipt")
        item = receipt(directory, name, state["publisher_sha256"])
        if item.get("drilled_at"):
            backup_replica.transfer(destination / name, item, folder, config, directory, scratch)
    config["latest"] = newest


def run(source, destination, directory, scratch, *, interval_hours=24, keep=7, min_age_hours=72,
        pins=(), prune=False, extra=(), replica_dir=None, recipient=None):
    require(1 <= interval_hours <= 87600 and keep >= 1 and 0 <= min_age_hours <= 87600,
            "invalid backup interval, retention count or age")
    require(type(prune) is bool, "expected explicit boolean for pruning")
    source = source.resolve()
    paths = [destination, directory, scratch]
    require((replica_dir is None) == (recipient is None), "provide both --replica-dir and --recipient")
    if replica_dir is not None:
        require(records.RECIPIENT.fullmatch(recipient), "expected a native age public recipient")
        paths.append(replica_dir)
    stores = list(backup.directories(source, extra).values())
    for index, path in enumerate(paths):
        require(not path.is_symlink(), "use direct paths for backup, records and scratch")
        for other in [source, *stores, *paths[:index]]:
            require(not path.resolve().is_relative_to(other.resolve())
                    and not other.resolve().is_relative_to(path.resolve()), "choose separate backup paths")
    require(private_path(directory, directory=True), "expected a private records directory")
    publisher = hashlib.sha256((source / "private/publisher.pub").read_bytes()).hexdigest()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = records.load(directory, publisher)
        location = str(destination.resolve())
        if state is None:
            require(not any(directory.glob("snapshot-*.json")), "missing schedule state, review receipts")
            state = dict(schema=1, publisher_sha256=publisher, destination=location)
        require(state["destination"] == location, "record directory belongs to a different backup destination")
        phase = "replication"
        try:
            now = utcnow()
            config = state.get("replication")
            if config:
                require(replica_dir is not None and str(replica_dir.resolve()) == config["directory"]
                        and recipient == config["recipient"], "restore the configured replica directory and recipient")
            elif replica_dir is not None:
                backup_replica.validate_recipient(recipient)
            phase = "backup"
            require(private_path(destination, directory=True), "expected a private backup destination")
            current = state.get("backup")
            last_drill = state.get("drill")
            if last_drill:
                require(records.timestamp(last_drill["timestamp"]) <= now, "restore drill timestamp in the future")
            if current:
                age = now - records.timestamp(current["timestamp"])
                require(age >= timedelta(0), "backup timestamp in the future")
                item = receipt(directory, current["id"], publisher)
                require(item["sha256"] == current["sha256"], "backup receipt changed")
                with (source / "private/publish.lock").open("rb") as lock:
                    fcntl.flock(lock, fcntl.LOCK_SH)
                    trust = feeds.continuity(source)
                records.check_publisher_history(item, dict(publisher_trust=trust))
            due = not current or age >= timedelta(hours=interval_hours) or trust != item.get("publisher_trust")
            if due:
                # A crash or full receipt volume after copying must not cause
                # each poll to leave another untracked copy of the private keys.
                previous = current["id"] if current else ""
                require(not any(records.SNAPSHOT.fullmatch(p.name) and p.name > previous
                                for p in destination.iterdir()),
                        "backup newer than schedule state, review interrupted capture")
                name = records.snapshot_id(now)
                path = destination / name
                require(not (directory / (name + ".json")).exists(), "backup receipt already exists")
                floor = current["reserved_generation"] if current else 1
                result = backup.create(source, path, extra=extra, minimum_generation=floor,
                                       previous=item if current else None)
                require(result["publisher_sha256"] == publisher, "publisher identity changed during backup")
                item = dict(result, schema=1, id=name, timestamp=now.isoformat())
                records.save(directory / (name + ".json"), item)
                current = state["backup"] = {key: item[key] for key in
                                             ("id", "timestamp", "sha256", "reserved_generation")}
                records.save(directory / records.STATE, state)
            else:
                name = current["id"]
                path = destination / name
                require(private_path(path, directory=True) and private_path(path / "publisher", directory=True),
                        "missing latest backup")
                ready = replica_dir is None or (config and config.get("latest") == name)
                if ready and not state.get("failure") and last_drill and last_drill["id"] == name:
                    if config:
                        phase = "replication"
                        require(backup_replica.target(replica_dir) == config["target"], "replica target changed")
                        backup_replica.check_stored(replica_dir, config, directory, item, full=False)
                    return dict(status="not-due", backup=current, drill=last_drill)

            phase = "drill"
            require(private_path(scratch, directory=True), "expected a private scratch directory")
            backup.recover(path, current["sha256"], scratch=scratch,
                           minimum_generation=current["reserved_generation"])
            completed = utcnow()
            require(completed >= now, "clock moved backwards during restore drill")
            item["drilled_at"] = completed.isoformat()
            records.save(directory / (name + ".json"), item)
            state["drill"] = dict(id=name, timestamp=item["drilled_at"])
            if replica_dir is not None:
                phase = "replication"
                if not config:
                    state["replication"] = dict(directory=str(replica_dir.resolve()), recipient=recipient, first=name)
                replicate(state, replica_dir, directory, destination, scratch, item)
            phase = "retention"
            plan = retention(destination, directory, publisher, name, keep=keep, min_age_hours=min_age_hours,
                             pins=pins, prune=prune, replica_dir=replica_dir, replication=state.get("replication"))
            state["failure"] = None
            records.save(directory / records.STATE, state)
            result = dict(status="completed", captured=due, backup=current, drill=state["drill"], retention=plan)
            if replica_dir is not None:
                result["replica_id"] = name
            return result
        except ERRORS as error:
            state["failure"] = phase
            records.save(directory / records.STATE, state)
            return dict(status="error", phase=phase, error=str(error), backup=state.get("backup"), drill=state.get("drill"))
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--records", type=Path, required=True, help="separate trusted receipt directory")
    parser.add_argument("--scratch", type=Path, required=True, help="private restore drill workspace")
    parser.add_argument("--replica-dir", type=Path, help="initialized, mounted off-site storage")
    parser.add_argument("--recipient", help="native age public recipient for the replica")
    parser.add_argument("--store", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--interval-hours", type=int, default=24, help="minimum hours between captures (default 24)")
    parser.add_argument("--every-minutes", type=int, help="poll in the foreground instead of checking once")
    parser.add_argument("--keep", type=int, default=7, help="retain newest successful drills (default 7)")
    parser.add_argument("--min-age-hours", type=int, default=72, help="minimum age before removal (default 72)")
    parser.add_argument("--pin", action="append", default=[], help="protect a drilled snapshot ID, repeatable")
    parser.add_argument("--prune", action="store_true", help="delete eligible backups after a successful drill")
    args = parser.parse_args()
    if (args.replica_dir is None) != (args.recipient is None) or (
            args.recipient is not None and not records.RECIPIENT.fullmatch(args.recipient)):
        parser.error("use --replica-dir with --recipient and a native age public key")
    if args.every_minutes is not None and not 1 <= args.every_minutes <= 60 * args.interval_hours:
        parser.error("poll interval must be positive and at most the capture interval")
    if not 1 <= args.interval_hours <= 87600 or args.keep < 1 or not 0 <= args.min_age_hours <= 87600:
        parser.error("use a positive interval and keep count and nonnegative age (up to 87600 hours)")
    while True:
        try:
            result = run(args.source, args.destination, args.records, args.scratch, interval_hours=args.interval_hours,
                         keep=args.keep, min_age_hours=args.min_age_hours, pins=args.pin,
                         prune=args.prune, extra=args.store, replica_dir=args.replica_dir, recipient=args.recipient)
        except ERRORS as error:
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
