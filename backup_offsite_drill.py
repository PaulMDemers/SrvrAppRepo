#!/usr/bin/env python3
"""Rehearse the latest encrypted restore on a separate recovery host."""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import sys
import tarfile
import time

import backup_receipts as receipts
import backup_replica as replica
import backup_state as records
import backup_trust
import release
from release import require
from release_monitor import private_path

ERRORS = (*release.RELEASE_ERRORS, KeyError, TypeError, tarfile.TarError)


def utcnow():
    return datetime.now(timezone.utc)


def select_local(folder, directory, job, now):
    backup_trust.require_unmanaged(directory, backup_trust.RECEIPTS)
    require(not (directory / receipts.PACKET).exists(), "signed receipts require --receipt-key")
    state = records.load(directory, job["publisher_sha256"])
    require(state and state.get("replication"), "missing replication state")
    config = state["replication"]
    require(config.get("target") == job["target"] == replica.target(folder), "wrong replica target")
    current = state.get("backup")
    tested = state.get("drill")
    require(current and tested and current["id"] == tested["id"] == config.get("latest"),
            "latest capture has not completed replication")
    captured = records.timestamp(current["timestamp"])
    require(captured <= records.timestamp(tested["timestamp"]) <= now, "inconsistent capture and drill times")
    path = directory / ("replica-" + current["id"] + ".json")
    saved = records.replica_receipt(path)
    require(saved["publisher_sha256"] == job["publisher_sha256"]
            and all(saved[k] == config[k] for k in ("target", "recipient"))
            and all(saved[k] == current[k] for k in ("id", "sha256", "reserved_generation")),
            "replica receipt mismatch")
    return path, saved, captured


def select(folder, directory, job, now, max_replica_hours, receipt_key, max_receipt_minutes):
    if receipt_key is None:
        path, saved, captured = select_local(folder, directory, job, now)
    else:
        path = directory / receipts.PACKET
        packet = receipts.load(path, receipt_key, now, max_receipt_minutes)
        saved = packet["receipts"][packet["latest"]]
        captured = records.timestamp(packet["captured_at"])
        require(saved["publisher_sha256"] == job["publisher_sha256"]
                and saved["target"] == job["target"] == replica.target(folder), "wrong receipt series")
    require(now - captured <= timedelta(hours=max_replica_hours), "latest replica is stale")
    previous = job.get("last_success")
    if previous:
        require(saved["id"] >= previous["id"] and saved["reserved_generation"] >= previous["reserved_generation"],
                "replica predates last successful drill")
        if saved["id"] == previous["id"]:
            require(saved["encrypted_sha256"] == previous["encrypted_sha256"], "replica changed")
    return path, saved


def run(folder, directory, status_dir, identity, scratch, *, interval_hours=168, max_replica_hours=30,
        force=False, minimum_generation=1, channel_floors=(), require_fresh=False,
        receipt_key=None, max_receipt_minutes=60):
    require(1 <= interval_hours <= 87600 and 1 <= max_replica_hours <= 87600, "invalid drill interval or age")
    require(1 <= minimum_generation <= 2147483647, "invalid generation floor")
    paths = (folder, directory, status_dir, scratch)
    for i, path in enumerate(paths):
        resolved = path.resolve()
        require(not identity.resolve().is_relative_to(resolved), "keep the identity in separate storage")
        for other in paths[:i]:
            require(not resolved.is_relative_to(other.resolve()) and not other.resolve().is_relative_to(resolved),
                    "use separate replica, records, status and scratch directories")
    require(private_path(status_dir, directory=True), "expected a private status directory")
    fd = os.open(status_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = status_dir / records.OFFSITE_STATUS
        job = records.offsite_status(path)
        now = utcnow()
        if job is None and receipt_key is not None:
            packet = receipts.load(directory / receipts.PACKET, receipt_key, now)
            current = packet["receipts"][packet["latest"]]
            job = dict(schema=1, publisher_sha256=current["publisher_sha256"], target=current["target"])
        elif job is None:
            require(private_path(directory, directory=True), "missing trusted records")
            state = records.read(directory / records.STATE)
            require(state and state.get("publisher_sha256"), "missing backup status")
            state = records.load(directory, state["publisher_sha256"])
            config = state.get("replication")
            require(config and config.get("target"), "missing replica target")
            job = dict(schema=1, publisher_sha256=state["publisher_sha256"], target=config["target"])
        else:
            previous = job.get("last_success")
            require(records.timestamp(job["attempted_at"]) <= now, "future attempt")
            if previous:
                age = now - records.timestamp(previous["timestamp"])
                require(age >= timedelta(0), "future success")
                if (not force and job["status"] == "ok" and interval_hours == job["interval_hours"]
                        and age < timedelta(hours=interval_hours)):
                    # Enrolled receivers recheck local trust on each poll so
                    # revocation is visible before the next weekly drill.
                    try:
                        if isinstance(receipt_key, Path):
                            receipts.load(directory / receipts.PACKET, receipt_key, now, max_receipt_minutes)
                        else:
                            backup_trust.require_unmanaged(directory, backup_trust.RECEIPTS)
                    except ERRORS:
                        job.update(attempted_at=now.isoformat(), status="failed", phase="selection")
                        records.save(path, job)
                        return dict(status="error", phase="selection", last_success=previous)
                    return dict(status="not-due", last_success=previous)
        # Preserve an open failure while retrying. Only a completed restore
        # can resolve it, even if a poll observes an intermediate status.
        if job.get("status") == "failed":
            job["retrying"] = True
        job.update(attempted_at=now.isoformat(), interval_hours=interval_hours, status="running", phase="selection")
        records.save(path, job)
        try:
            ledger, saved = select(folder, directory, job, now, max_replica_hours, receipt_key, max_receipt_minutes)
            job["phase"] = "restore"
            records.save(path, job)
            result = replica.recover(folder, ledger, identity=identity, scratch=scratch,
                                     minimum_generation=minimum_generation, channel_floors=channel_floors,
                                     require_fresh=require_fresh, receipt_key=receipt_key,
                                     snapshot_id=saved["id"] if receipt_key else None)
            job["phase"] = "validation"
            checked = (records.replica_receipt(ledger) if receipt_key is None else
                       receipts.load(ledger, receipt_key, utcnow())["receipts"].get(saved["id"]))
            require(checked == saved and replica.target(folder) == job["target"],
                    "replica changed during drill")
            require(all(result[k] == saved[k] for k in ("publisher_sha256", "sha256", "reserved_generation")),
                    "restored publisher differs from receipt")
            if "coverage" in saved:
                require(saved["coverage"] == {k: result[k] for k in replica.COVERAGE},
                        "restored release history differs from receipt")
            completed = utcnow()
            require(completed >= now, "clock moved backwards")
            success = dict(id=saved["id"], timestamp=completed.isoformat(), encrypted_sha256=saved["encrypted_sha256"],
                           reserved_generation=result["reserved_generation"], expired=bool(result["expired"]))
            job.update(status="ok", phase="complete", last_success=success)
        except ERRORS:
            # The exported status contains no identity paths or tool diagnostics.
            job["status"] = "failed"
        job.pop("retrying", None)
        records.save(path, job)
        return dict(status="completed" if job["status"] == "ok" else "error",
                    phase=job["phase"], last_success=job.get("last_success"))
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path, help="read-only replica mount")
    parser.add_argument("--records", type=Path, required=True, help="trusted copy of publisher records")
    pins = parser.add_mutually_exclusive_group()
    pins.add_argument("--receipt-key", help="pinned public key for signed receipt delivery")
    pins.add_argument("--receipt-trust-dir", dest="receipt_key", type=Path,
                      help="local receipt verification policy directory")
    parser.add_argument("--max-receipt-age-minutes", type=int, help="maximum signed delivery age (default 60)")
    parser.add_argument("--status-dir", type=Path, required=True, help="private recovery host status directory")
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--interval-hours", type=int, default=168)
    parser.add_argument("--max-replica-age-hours", type=int, default=30)
    parser.add_argument("--min-generation", type=int, default=1)
    parser.add_argument("--min-channel", action="append", default=[])
    parser.add_argument("--require-fresh", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--every-minutes", type=int, help="poll continuously in the foreground")
    mode.add_argument("--force", action="store_true", help="run once even if the last drill is recent")
    args = parser.parse_args()
    if args.receipt_key is not None and not backup_trust.valid_pin(args.receipt_key):
        parser.error("use a 64-character hex --receipt-key")
    if args.max_receipt_age_minutes is not None and (
            not args.receipt_key or not 1 <= args.max_receipt_age_minutes <= 10080):
        parser.error("use --receipt-key or --receipt-trust-dir and 1..10080 minutes for receipt age")
    if not 1 <= args.interval_hours <= 87600 or not 1 <= args.max_replica_age_hours <= 87600:
        parser.error("use 1..87600 hours for drill interval and maximum age")
    if not 1 <= args.min_generation <= 2147483647:
        parser.error("invalid minimum generation")
    if args.every_minutes is not None and not 1 <= args.every_minutes <= args.interval_hours * 60:
        parser.error("poll interval must be positive and at most the drill interval")
    while True:
        try:
            result = run(args.folder, args.records, args.status_dir, args.identity, args.scratch,
                         interval_hours=args.interval_hours, max_replica_hours=args.max_replica_age_hours,
                         minimum_generation=args.min_generation, channel_floors=args.min_channel,
                         require_fresh=args.require_fresh, force=args.force, receipt_key=args.receipt_key,
                         max_receipt_minutes=args.max_receipt_age_minutes or 60)
        except ERRORS:
            result = dict(status="error", phase="schedule")
        print(json.dumps(result, sort_keys=True), flush=True)
        if args.every_minutes is None:
            return int(result["status"] == "error")
        time.sleep(60 * args.every_minutes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
