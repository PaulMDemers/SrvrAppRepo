#!/usr/bin/env python3
"""Publish and receive a signed inventory of verified off-site backup receipts."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
import time

import backup_state as records
import backup_transfer as transfer
import backup_trust as trust
from backup_transfer import require
from release_monitor import private_path

CHANNEL = trust.RECEIPTS
PACKET = CHANNEL.packet
KEY = "receipt-signing.pem"
DOMAIN = CHANNEL.domain
MAX_BYTES = 1024 * 1024
FIELDS = CHANNEL.fields
RECEIPT = {"schema", "verified", "id", "sha256", "publisher_sha256", "reserved_generation",
           "recipient", "target", "encrypted_sha256", "encrypted_bytes"}
HASH = re.compile("[0-9a-f]{64}")
TARGET = re.compile("[0-9a-f]{32}")


def utcnow():
    return datetime.now(timezone.utc)


def validate_coverage(history):
    hashes = ("bootstrap_root_sha256", "root_sha256", "working_timestamp_sha256")
    require(isinstance(history, dict) and set(history) - {"publisher_trust"} == {*hashes, "scope", "generation", "root_version", "stores"}
            and all(HASH.fullmatch(history[k]) for k in hashes)
            and history["scope"] in ("profile", "system") and isinstance(history["stores"], dict)
            and all(type(history[k]) is int and history[k] > 0 for k in ("generation", "root_version")),
            "invalid release history")
    for name, store in history["stores"].items():
        require(re.fullmatch(r"releases|stores/[a-zA-Z0-9][a-zA-Z0-9_.-]*", name)
                and isinstance(store, dict) and set(store) == {"channels", "timestamp_sha256", "generations", "pending"}
                and type(store["generations"]) is int and store["generations"] >= 0
                and isinstance(store["pending"], list) and all(type(n) is int and n > 0 for n in store["pending"])
                and isinstance(store["channels"], dict) and isinstance(store["timestamp_sha256"], dict)
                and store["channels"].keys() == store["timestamp_sha256"].keys()
                and set(store["channels"]) <= {"development", "testing", "stable"}
                and all(type(n) is int and n > 0 for n in store["channels"].values())
                and all(HASH.fullmatch(h) for h in store["timestamp_sha256"].values()), "invalid store history")


def validate_inventory(packet, now):
    items = packet["receipts"]
    require(isinstance(items, dict) and items and max(items) == packet["latest"], "missing latest receipt")
    current = records.validate_replica_receipt(items[packet["latest"]])
    issued, captured, drilled = (records.timestamp(packet[k]) for k in ("issued_at", "captured_at", "drilled_at"))
    require(records.snapshot_id(captured) == packet["latest"] and captured <= drilled <= issued <= now
            and packet["captured_at"] == captured.isoformat() and packet["drilled_at"] == drilled.isoformat()
            and packet["issued_at"] == issued.isoformat(),
            "inconsistent receipt times")
    for name, item in items.items():
        records.validate_replica_receipt(item)
        require(name == item["id"] and set(item) <= RECEIPT | {"coverage"}
                and all(item[k] == current[k] for k in ("publisher_sha256", "target", "recipient"))
                and item["reserved_generation"] <= current["reserved_generation"], "conflicting replica receipt")
        if "coverage" in item:
            validate_coverage(item["coverage"])
            records.check_publisher_history(item["coverage"], current.get("coverage", {}))
    return current


def verify(packet, public, now, max_minutes=None):
    transfer.verify(DOMAIN, packet, public, FIELDS, "receipt")
    current = validate_inventory(packet, now)
    if max_minutes is not None:
        require(1 <= max_minutes <= 10080 and now - records.timestamp(packet["issued_at"])
                <= timedelta(minutes=max_minutes), "stale receipt transfer")
    return current


def load(path, public, now, max_minutes=None):
    require(private_path(path.parent, directory=True) and private_path(path),
            "missing signed receipts")
    with path.open("rb") as stream:
        packet = transfer.decode(stream.read(MAX_BYTES + 1), MAX_BYTES)
    verify(packet, trust.current_key(public, CHANNEL, path.parent, packet), now, max_minutes)
    return packet


def inventory(directory, now):
    summary = records.read(directory / records.STATE)
    require(summary and summary.get("publisher_sha256"), "missing publisher records")
    state = records.load(directory, summary["publisher_sha256"])
    config, current, drill = (state.get(k) for k in ("replication", "backup", "drill"))
    require(config and current and drill and config.get("latest") == current["id"] == drill["id"],
            "latest backup, drill and transfer must agree")
    items = {}
    total = 0
    for path in sorted(directory.iterdir()):
        require(not path.match("retiring-replica-*.json"), "interrupted retirement needs review")
        if not path.match("replica-snapshot-*.json"):
            continue
        total += path.stat(follow_symlinks=False).st_size
        require(total <= MAX_BYTES, "receipt inventory exceeds one MiB")
        item = records.replica_receipt(path)
        name = item["id"]
        require(path.name == "replica-" + name + ".json" and config["first"] <= name <= config["latest"]
                and item["publisher_sha256"] == state["publisher_sha256"]
                and all(item[k] == config[k] for k in ("target", "recipient")), "foreign receipt")
        items[name] = item
    require(current["id"] in items and all(items[current["id"]][k] == current[k]
            for k in ("sha256", "reserved_generation")), "latest receipt conflicts with backup status")
    payload = dict(schema=1, issued_at=now.isoformat(), captured_at=current["timestamp"],
                   drilled_at=drill["timestamp"], latest=current["id"], receipts=items)
    validate_inventory(payload, now)
    return payload


def commit(directory, packet, public, now, *, incoming, source=None):
    """The complete signed file is also the durable ordering checkpoint."""
    output = directory / PACKET
    previous = records.read(output)
    prior = trust.previous_key(public, CHANNEL, directory, previous, incoming)
    if previous:
        old = verify(previous, prior, now)
        new = packet["receipts"][packet["latest"]]
        if previous == packet:
            return "unchanged"
        require(records.timestamp(packet["issued_at"]) > records.timestamp(previous["issued_at"]),
                "receipt transfer replay")
        require(all(new[k] == old[k] for k in ("publisher_sha256", "target", "recipient")),
                "receipt series changed")
        records.check_publisher_history(old.get("coverage", {}), new.get("coverage", {}))
        require(new["id"] >= old["id"] and new["reserved_generation"] >= old["reserved_generation"],
                "receipt history moved backwards")
        require(records.timestamp(packet["drilled_at"]) >= records.timestamp(previous["drilled_at"]),
                "local drill time moved backwards")
        for name in packet["receipts"].keys() - previous["receipts"].keys():
            require(name > old["id"], "unexpected historical receipt")
        for name in previous["receipts"].keys() & packet["receipts"].keys():
            require(previous["receipts"][name] == packet["receipts"][name], "existing receipt changed")
        if source is not None:
            for name in previous["receipts"].keys() - packet["receipts"].keys():
                archived = source / ("retired-replica-" + name + ".json")
                require(records.replica_receipt(archived) == previous["receipts"][name],
                        "missing retirement evidence")
    trust.save_packet(public, CHANNEL, directory, packet)
    return "published" if source is not None else "received"


def publish(directory, key_dir, outbox, *, trust_dir=None, keyring_dir=None):
    require((key_dir is None) != (keyring_dir is None), "choose one signing key source")
    transfer.separate(directory, key_dir or keyring_dir, outbox)
    with transfer.locked(directory), transfer.locked(outbox):
        key, public, pin = trust.signing_material(trust_dir, CHANNEL, outbox, KEY, key_dir, keyring_dir)
        now = utcnow()
        payload = inventory(directory, now)
        packet = transfer.sign(DOMAIN, payload, key)
        status = commit(outbox, packet, pin, now, incoming=public, source=directory)
    return dict(status=status, latest=packet["latest"], count=len(packet["receipts"]))


def receive(destination, public, publisher, target, *, url=None, ca_file=None, inbox=None, max_minutes=60):
    require(HASH.fullmatch(publisher) and TARGET.fullmatch(target) and trust.valid_pin(public),
            "invalid publisher, target or receipt key")
    if inbox is not None:
        transfer.separate(destination, inbox)
    packet = transfer.fetch(PACKET, MAX_BYTES, url=url, ca_file=ca_file, inbox=inbox)
    with transfer.locked(destination):
        now = utcnow()
        incoming = trust.current_key(public, CHANNEL, destination, packet)
        current = verify(packet, incoming, now, max_minutes)
        require(current["publisher_sha256"] == publisher and current["target"] == target,
                "receipt publisher or target mismatch")
        status = commit(destination, packet, public, now, incoming=incoming)
    return dict(status=status, latest=packet["latest"], count=len(packet["receipts"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("key_dir", type=Path)
    send = commands.add_parser("publish", allow_abbrev=False)
    send.add_argument("--records", type=Path, required=True)
    keys = send.add_mutually_exclusive_group(required=True)
    keys.add_argument("--key-dir", type=Path)
    keys.add_argument("--keyring-dir", type=Path, help="private directories named by the active public pin")
    send.add_argument("--outbox", type=Path, required=True)
    send.add_argument("--trust-dir", type=Path, help="local signing policy directory")
    get = commands.add_parser("receive", allow_abbrev=False)
    get.add_argument("--destination", type=Path, required=True)
    pins = get.add_mutually_exclusive_group(required=True)
    pins.add_argument("--public-key", help="pinned Ed25519 key in hex")
    pins.add_argument("--trust-dir", type=Path, dest="public_key", help="local verification policy directory")
    get.add_argument("--publisher-sha256", required=True)
    get.add_argument("--target", required=True)
    source = get.add_mutually_exclusive_group(required=True)
    source.add_argument("--url")
    source.add_argument("--inbox", type=Path)
    get.add_argument("--ca-file", type=Path)
    get.add_argument("--max-age-minutes", type=int, default=60)
    for command in (send, get):
        command.add_argument("--every-minutes", type=int)
    args = parser.parse_args()
    if args.action == "keygen":
        print(json.dumps(transfer.keygen(args.key_dir, KEY)))
        return 0
    if args.action == "publish" and args.keyring_dir and not args.trust_dir:
        parser.error("--keyring-dir requires --trust-dir")
    if args.every_minutes is not None and not 1 <= args.every_minutes <= 10080:
        parser.error("invalid polling interval")
    if args.action == "receive" and ((args.ca_file and not args.url) or not trust.valid_pin(args.public_key)
                                     or not HASH.fullmatch(args.publisher_sha256) or not TARGET.fullmatch(args.target)
                                     or not 1 <= args.max_age_minutes <= 10080):
        parser.error("check the CA, pinned key, publisher, target and transfer age")
    while True:
        try:
            if args.action == "publish":
                result = publish(args.records, args.key_dir, args.outbox, trust_dir=args.trust_dir,
                                 keyring_dir=args.keyring_dir)
            else:
                result = receive(args.destination, args.public_key, args.publisher_sha256, args.target,
                                 url=args.url, ca_file=args.ca_file, inbox=args.inbox, max_minutes=args.max_age_minutes)
        except transfer.ERRORS as error:
            result = dict(status="error", phase=args.action, reason=transfer.diagnostic(error))
        print(json.dumps(result, sort_keys=True), flush=True)
        if args.every_minutes is None:
            return int(result["status"] == "error")
        time.sleep(60 * args.every_minutes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", phase="setup", reason=transfer.diagnostic(error))))
        sys.exit(1)
