#!/usr/bin/env python3
"""Transfer age-encrypted snapshots to a mounted store and recover them offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile

import backup
import backup_receipts
import backup_state as records
import backup_trust
import release
from release import require
from release_monitor import private_path

MARKER = ".srvrapprepo-target"
COVERAGE = ("bootstrap_root_sha256", "scope", "generation", "working_timestamp_sha256",
            "root_version", "root_sha256", "stores")


def coverage(item):
    result = {key: item[key] for key in COVERAGE}
    if item.get("publisher_trust"):
        result["publisher_trust"] = item["publisher_trust"]
    return result


def target(folder, *, initialize=False):
    require(private_path(folder, directory=True), "expected a private replica directory")
    path = folder / MARKER
    if initialize:
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(secrets.token_hex(16) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        records.sync_directory(folder)
    require(private_path(path) and path.stat().st_size == 33, "missing replica target marker")
    value = path.read_text().strip()
    require(re.fullmatch("[a-f0-9]{32}", value), "invalid replica target marker")
    return value


def validate_recipient(recipient):
    """Let age validate a new public key before binding it to the schedule."""
    require(records.RECIPIENT.fullmatch(recipient), "expected a native age public recipient")
    result = subprocess.run(["age", "-e", "-r", recipient], input=b"", stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    require(result.returncode == 0, "invalid age recipient")


def encrypt(snapshot, recipient, output):
    # Only the encrypted stream is staged. Never pass the identity to a publisher.
    with subprocess.Popen(["age", "-e", "-r", recipient], stdin=subprocess.PIPE, stdout=output,
                          stderr=subprocess.DEVNULL) as process:
        with process.stdin, tarfile.open(fileobj=process.stdin, mode="w|", dereference=False) as archive:
            archive.add(snapshot / "publisher", arcname="publisher")
        require(process.wait() == 0, "age encryption failed")
    output.seek(0)
    require(output.readline(64) == b"age-encryption.org/v1\n", "invalid age output")
    output.seek(0)


def replica_path(folder, receipt):
    path = folder / (receipt["id"] + ".tar.age")
    require(private_path(path) and path.stat().st_size == receipt["encrypted_bytes"],
            "missing or truncated replica")
    return path


def checked_copy(folder, receipt, output=None):
    """Read the whole remote object, optionally staging exactly the checked bytes."""
    path = replica_path(folder, receipt)
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            if output is not None:
                output.write(chunk)
    require(digest.hexdigest() == receipt["encrypted_sha256"], "replica fingerprint mismatch")


def binding(item, config):
    expected = {key: item[key] for key in ("id", "sha256", "publisher_sha256", "reserved_generation")}
    return dict(expected, schema=1, recipient=config["recipient"], target=config["target"])


def check_stored(folder, config, directory, item, *, full):
    saved = records.replica_receipt(directory / ("replica-" + item["id"] + ".json"))
    require(all(saved[k] == v for k, v in binding(item, config).items()), "conflicting replica receipt")
    if full:
        checked_copy(folder, saved)
    else:
        replica_path(folder, saved)


def transfer(snapshot, item, folder, config, directory, scratch):
    """Commit a receipt only after reading the published bytes back from the mount."""
    name = item["id"]
    path = folder / (name + ".tar.age")
    ledger = directory / ("replica-" + name + ".json")
    expected = binding(item, config)
    saved = records.read(ledger)
    if saved is not None:
        require(type(saved.get("verified")) is bool and all(saved.get(k) == v for k, v in expected.items()),
                "conflicting replica receipt")
    if not private_path(path):
        require(not saved or not saved.get("verified"), "previously verified replica missing")
        require(private_path(snapshot, directory=True) and private_path(snapshot / "publisher", directory=True),
                "missing snapshot for replication")
        require(backup.inventory(snapshot / "publisher")["sha256"] == item["sha256"],
                "snapshot changed before replication")
        with tempfile.TemporaryFile(dir=scratch) as encrypted:
            encrypt(snapshot, config["recipient"], encrypted)
            require(backup.inventory(snapshot / "publisher")["sha256"] == item["sha256"],
                    "snapshot changed during encryption")
            # Keep the release history needed for safe off-site retirement
            # after the corresponding local snapshot receipt has been retired.
            saved = dict(expected, coverage=coverage(item),
                         encrypted_bytes=os.fstat(encrypted.fileno()).st_size,
                         encrypted_sha256=hashlib.file_digest(encrypted, "sha256").hexdigest(), verified=False)
            # Persist the expected digest before exposing the object. After a crash
            # a retry can authenticate an existing object without overwriting it.
            records.save(ledger, saved)
            encrypted.seek(0)
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                candidate = Path(tmp) / "upload"
                with candidate.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    shutil.copyfileobj(encrypted, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(candidate, path)
    require(saved, "unrecognized replica already exists")
    records.sync_directory(folder)
    checked_copy(folder, saved)
    if not saved.get("verified"):
        records.save(ledger, dict(saved, verified=True))


def unpack(stream, root):
    """Recreate only regular files, directories and relative channel links."""
    links = []
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for member in archive:
            parts = member.name.split("/")
            require(parts[0] == "publisher" and len(parts) <= 12
                    and not {"", ".", ".."}.intersection(parts), "unsafe archive path")
            path = root.joinpath(*parts)
            if member.isdir():
                path.mkdir(mode=0o700)
            elif member.isreg():
                with archive.extractfile(member) as source, path.open("xb") as out:
                    os.fchmod(out.fileno(), 0o600)
                    shutil.copyfileobj(source, out)
            else:
                require(member.issym() and path.name in release.CHANNELS
                        and re.fullmatch("generation-[1-9][0-9]*/public", member.linkname),
                        "unsupported archive entry")
                links.append((path, member.linkname))
    # No file or directory is extracted through a symlink.
    for path, link in links:
        path.symlink_to(link, target_is_directory=True)


def recover(folder, ledger, *, identity=None, scratch=None, destination=None,
            minimum_generation=1, channel_floors=(), require_fresh=False,
            receipt_key=None, snapshot_id=None, feed_sha256=None, policy_sha256=None):
    require(private_path(folder, directory=True), "expected a private replica directory")
    require(not ledger.resolve().is_relative_to(folder.resolve()), "use an independent replica receipt")
    if receipt_key is None:
        backup_trust.require_unmanaged(ledger.parent, backup_trust.RECEIPTS)
        require(snapshot_id is None, "select a snapshot only with a receipt key")
        saved = records.replica_receipt(ledger)
    else:
        packet = backup_receipts.load(ledger, receipt_key, backup_receipts.utcnow())
        name = packet["latest"] if snapshot_id is None else snapshot_id
        require(name in packet["receipts"], "snapshot missing from signed inventory")
        saved = packet["receipts"][name]
        if destination is not None:
            latest = packet["receipts"][packet["latest"]]
            records.check_publisher_history(latest.get("coverage", {}), saved.get("coverage", {}))
        require(target(folder) == saved["target"], "wrong signed replica target")
    if identity is None:
        require(destination is None and scratch is None, "recovery requires an identity")
        checked_copy(folder, saved)
        return dict(id=saved["id"], encrypted_sha256=saved["encrypted_sha256"])
    require(private_path(identity), "expected a private age identity")
    require(private_path(scratch, directory=True), "expected a private scratch directory")
    for path in (identity, scratch, destination):
        if path is not None:
            require(not path.resolve().is_relative_to(folder.resolve()), "keep recovery material off the replica")
    require(1 <= minimum_generation <= 2147483647, "invalid generation floor")
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp)
        with tempfile.TemporaryFile(dir=root) as encrypted, tempfile.TemporaryFile(dir=root) as plain:
            checked_copy(folder, saved, encrypted)
            encrypted.seek(0)
            result = subprocess.run(["age", "-d", "-i", identity.resolve()], stdin=encrypted,
                                    stdout=plain, stderr=subprocess.DEVNULL)
            require(result.returncode == 0, "age decryption failed")
            plain.seek(0)
            unpack(plain, root)
        public = root / "publisher/private/publisher.pub"
        require(hashlib.sha256(public.read_bytes()).hexdigest() == saved["publisher_sha256"],
                "replica publisher differs from receipt")
        return backup.recover(root, saved["sha256"], destination=destination,
                              minimum_generation=max(minimum_generation, saved["reserved_generation"]),
                              channel_floors=channel_floors, require_fresh=require_fresh,
                              expected_trust=saved.get("coverage", {}).get("publisher_trust"),
                              feed_sha256=feed_sha256, policy_sha256=policy_sha256)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "verify", "drill", "restore"):
        command = commands.add_parser(action, allow_abbrev=False)
        command.add_argument("folder", type=Path)
        if action != "init":
            command.add_argument("--receipt", type=Path, required=True)
            pins = command.add_mutually_exclusive_group()
            pins.add_argument("--receipt-key", help="pinned public key for a signed receipt inventory")
            pins.add_argument("--receipt-trust-dir", dest="receipt_key", type=Path,
                              help="local receipt verification policy directory")
            command.add_argument("--snapshot-id", help="select a retained snapshot from a signed inventory")
        if action in ("drill", "restore"):
            command.add_argument("--identity", type=Path, required=True)
            command.add_argument("--scratch", type=Path, required=True)
            command.add_argument("--min-generation", type=int, default=1)
            command.add_argument("--min-channel", action="append", default=[])
            command.add_argument("--policy-sha256")
            command.add_argument("--feed-sha256")
            command.add_argument("--require-fresh", action="store_true")
        if action == "restore":
            command.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "init":
        result = dict(target=target(args.folder, initialize=True))
    elif args.action == "verify":
        result = recover(args.folder, args.receipt, receipt_key=args.receipt_key, snapshot_id=args.snapshot_id)
    else:
        result = recover(args.folder, args.receipt, identity=args.identity, scratch=args.scratch,
                         destination=getattr(args, "destination", None), minimum_generation=args.min_generation,
                         channel_floors=args.min_channel, require_fresh=args.require_fresh,
                         receipt_key=args.receipt_key, snapshot_id=args.snapshot_id,
                         feed_sha256=args.feed_sha256, policy_sha256=args.policy_sha256)
    print(json.dumps(dict(result, ok=True, action=args.action), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (*release.RELEASE_ERRORS, tarfile.TarError, KeyError, TypeError) as error:
        print(json.dumps(dict(ok=False, error=str(error))))
        sys.exit(1)
