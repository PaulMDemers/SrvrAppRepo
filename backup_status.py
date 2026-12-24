#!/usr/bin/env python3
"""Sign recovery host drill reports and receive them through HTTPS or a mounted exchange."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time

import backup_state as records
import backup_transfer as transfer
from backup_transfer import ERRORS, PUBLIC, diagnostic, locked, require, separate
from release_monitor import alert, private_path

PACKET = "offsite-drill.signed.json"
KEY = "status-signing.pem"
DOMAIN = b"SrvrAppRepo/offsite-drill-status/v1\0"
MAX_BYTES = 16384


def utcnow():
    return datetime.now(timezone.utc)


def keygen(directory):
    return transfer.keygen(directory, KEY)


def validate_report(job, issued):
    """Allow only the drill worker's public status fields into a signed packet."""
    records.validate_offsite(job)
    require(set(job) <= {"schema", "publisher_sha256", "target", "attempted_at", "interval_hours",
                         "status", "phase", "last_success", "retrying"}, "unexpected status fields")
    success = job.get("last_success")
    if success:
        require(set(success) == {"id", "timestamp", "encrypted_sha256", "reserved_generation", "expired"},
                "unexpected success fields")
        completed = records.timestamp(success["timestamp"])
        require(completed.isoformat() == success["timestamp"] and completed <= issued, "invalid success time")
    attempted = records.timestamp(job["attempted_at"])
    require(attempted.isoformat() == job["attempted_at"] and attempted <= issued, "invalid attempt time")


def verify(packet, public, now):
    transfer.verify(DOMAIN, packet, public, {"schema", "issued_at", "report"}, "status")
    issued = records.timestamp(packet["issued_at"])
    require(issued <= now, "status transfer clock ahead")
    validate_report(packet["report"], issued)
    return issued


def check_progress(previous, current):
    """Refresh delivery time without allowing old attempts to replace newer results."""
    old, new = previous["report"], current["report"]
    require(all(old[k] == new[k] for k in ("publisher_sha256", "target")), "status series changed")
    require(records.timestamp(current["issued_at"]) > records.timestamp(previous["issued_at"]),
            "status transfer replay")
    prior, attempt = records.timestamp(old["attempted_at"]), records.timestamp(new["attempted_at"])
    require(attempt >= prior, "older drill attempt")
    if attempt == prior and old != new:
        require(old["status"] == "running" and not (old["phase"] == "restore" and new["phase"] == "selection"),
                "conflicting drill result")
    if old.get("last_success"):
        a, b = old["last_success"], new.get("last_success")
        require(b and b["id"] >= a["id"] and b["reserved_generation"] >= a["reserved_generation"]
                and (a == b or records.timestamp(b["timestamp"]) > records.timestamp(a["timestamp"]))
                and (a["id"] != b["id"] or a["encrypted_sha256"] == b["encrypted_sha256"]),
                "previous drill success lost or changed")


def publish(status_dir, key_dir, outbox):
    separate(status_dir, key_dir, outbox)
    key = transfer.signing_key(key_dir, KEY)
    with locked(outbox):
        job = records.offsite_status(status_dir / records.OFFSITE_STATUS)
        now = utcnow()
        validate_report(job, now)
        payload = dict(schema=1, issued_at=now.isoformat(), report=job)
        packet = transfer.sign(DOMAIN, payload, key)
        previous = records.read(outbox / PACKET)
        if previous:
            verify(previous, key.public_key().public_bytes_raw().hex(), now)
            check_progress(previous, packet)
        records.save(outbox / PACKET, packet)
    return dict(status="published", issued_at=packet["issued_at"])


def receive(directory, destination, public, *, url=None, ca_file=None, inbox=None, max_minutes=60):
    require((inbox is None) != (url is None) and (url or ca_file is None), "choose one transfer source")
    require(1 <= max_minutes <= 10080 and PUBLIC.fullmatch(public), "invalid transfer age or public key")
    require(private_path(directory, directory=True), "expected private publisher records")
    separate(directory, destination, *([inbox] if inbox is not None else []))
    packet = transfer.fetch(PACKET, MAX_BYTES, url=url, ca_file=ca_file, inbox=inbox)
    with locked(destination):
        now = utcnow()
        issued = verify(packet, public, now)
        require(now - issued <= timedelta(minutes=max_minutes), "stale status transfer")
        job = packet["report"]
        records.check_offsite_binding(directory, job["publisher_sha256"], job)
        output = destination / PACKET
        previous = records.read(output)
        if previous:
            verify(previous, public, now)
            if previous == packet:
                return dict(status="unchanged", issued_at=packet["issued_at"])
            check_progress(previous, packet)
        records.save(output, packet)
    return dict(status="received", issued_at=packet["issued_at"])


def health(directory, path, now, report, max_hours, public, max_minutes):
    """Recheck the signed local copy without a network call under the publisher lock."""
    if not private_path(path.parent, directory=True) or not private_path(path):
        report["alerts"].append(alert("offsite-status-missing", "backup"))
        return
    with path.open("rb") as stream:
        packet = transfer.decode(stream.read(MAX_BYTES + 1), MAX_BYTES)
    issued = verify(packet, public, now)
    age = now - issued
    report["offsite_status_age_seconds"] = int(age.total_seconds())
    if age > timedelta(minutes=max_minutes):
        report["alerts"].append(alert("offsite-status-stale", "backup"))
    records.offsite_health(directory, path, now, report, max_hours, verified_job=packet["report"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("key_dir", type=Path)
    send = commands.add_parser("publish", allow_abbrev=False)
    send.add_argument("--status-dir", type=Path, required=True)
    send.add_argument("--key-dir", type=Path, required=True)
    send.add_argument("--outbox", type=Path, required=True)
    get = commands.add_parser("receive", allow_abbrev=False)
    get.add_argument("--records", type=Path, required=True)
    get.add_argument("--destination", type=Path, required=True)
    get.add_argument("--public-key", required=True, help="pinned status signing public key in hex")
    source = get.add_mutually_exclusive_group(required=True)
    source.add_argument("--url")
    source.add_argument("--inbox", type=Path)
    get.add_argument("--ca-file", type=Path)
    get.add_argument("--max-age-minutes", type=int, default=60)
    for command in (send, get):
        command.add_argument("--every-minutes", type=int)
    args = parser.parse_args()
    if args.action == "keygen":
        print(json.dumps(keygen(args.key_dir)))
        return 0
    if args.every_minutes is not None and not 1 <= args.every_minutes <= 10080:
        parser.error("invalid polling interval")
    if args.action == "receive" and ((args.ca_file and not args.url) or not PUBLIC.fullmatch(args.public_key)
                                     or not 1 <= args.max_age_minutes <= 10080):
        parser.error("check the HTTPS CA, pinned public key and maximum transfer age")
    while True:
        try:
            if args.action == "publish":
                result = publish(args.status_dir, args.key_dir, args.outbox)
            else:
                result = receive(args.records, args.destination, args.public_key, url=args.url,
                                 ca_file=args.ca_file, inbox=args.inbox, max_minutes=args.max_age_minutes)
        except ERRORS as error:
            result = dict(status="error", phase=args.action, reason=diagnostic(error))
        print(json.dumps(result, sort_keys=True), flush=True)
        if args.every_minutes is None:
            return int(result["status"] == "error")
        time.sleep(60 * args.every_minutes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except ERRORS as error:
        print(json.dumps(dict(status="error", phase="setup", reason=diagnostic(error))))
        sys.exit(1)
