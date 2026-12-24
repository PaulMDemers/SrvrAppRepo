#!/usr/bin/env python3
"""Publish and follow signed transfer key policies for backup services."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sys
import time

import backup_state as records
import backup_transfer as transfer
import backup_trust as trust
from backup_transfer import require

KEY = "transfer-authority.pem"
DOMAIN = b"SrvrAppRepo/transfer-key-policy/v1\0"
FIELDS = frozenset(("schema", "channel", "stream", "revision", "issued_at", *trust.KEY_FIELDS))
LIMIT = 256 * 1024


def utcnow():
    return datetime.now(timezone.utc)


def filename(channel):
    return channel.name + "-keys.signed.json"


def validate(packet, channel, authority, now, *, fresh=True):
    transfer.verify(DOMAIN, packet, authority, FIELDS, "key policy")
    require(packet["channel"] == channel.name and trust.is_key(packet["stream"])
            and type(packet["revision"]) is int and packet["revision"] > 0, "invalid distribution channel or revision")
    require(authority not in trust.key_history(packet), "use a separate distribution authority")
    issued = records.timestamp(packet["issued_at"])
    require(issued <= now, "future key policy")
    require(not fresh or now - issued < trust.MAX_POLICY_AGE, "expired key policy")
    return issued


def result(packet, authority, status):
    return dict(status=status, channel=packet["channel"], authority=authority, stream=packet["stream"],
                revision=packet["revision"], issued_at=packet["issued_at"])


def publish(directory, channel, key_dir, action, public=None):
    """The private authoritative copy is also the only file exported to followers."""
    transfer.separate(directory, key_dir)
    key = transfer.signing_key(key_dir, KEY)
    authority = key.public_key().public_bytes_raw().hex()
    with transfer.locked(directory):
        path = directory / filename(channel)
        previous = records.read(path)
        now = utcnow()
        if action == "init":
            require(previous is None and trust.is_key(public), "expected a new stream and initial pin")
            payload = dict(schema=1, channel=channel.name, stream=secrets.token_hex(32), revision=1,
                           active=public, staged=None, retired=[], revoked=[])
        else:
            require(previous is not None, "missing authoritative key policy")
            issued = validate(previous, channel, authority, now, fresh=False)
            require(now > issued, "distribution clock did not advance")
            payload = {k: previous[k] for k in FIELDS}
            if action != "renew":
                payload.update(trust.change_keys(previous, action, public))
            payload["revision"] += 1
        payload["issued_at"] = now.isoformat()
        packet = transfer.sign(DOMAIN, payload, key)
        validate(packet, channel, authority, now)
        require(len(json.dumps(packet, sort_keys=True).encode()) + 1 <= LIMIT, "key policy too large")
        records.save(path, packet)
        return result(packet, authority, "published")


def reconcile(policy, packet):
    """Catch up across missed revisions without undoing local revocations."""
    known = trust.key_history(packet)
    require(all(k is None or k in known for k in (policy["active"], policy["staged"])),
            "key policy omitted a live pin")
    revoked = set(packet["revoked"]) | set(policy["revoked"])
    retired = (set(packet["retired"]) | set(policy["retired"])) - revoked

    def live(pin):
        require(pin not in retired, "cannot restore a retired key")
        return None if pin in revoked else pin

    return dict(active=live(packet["active"]), staged=live(packet["staged"]),
                retired=sorted(retired), revoked=sorted(revoked))


def sync(directory, channel, *, authority=None, stream=None, minimum=None, inbox=None, url=None, ca_file=None):
    """Fetch outside the endpoint lock, then check against the latest local state."""
    enrolling = authority is not None
    if enrolling:
        require(trust.is_key(authority) and trust.is_key(stream) and type(minimum) is int and minimum > 0,
                "pin an independent authority, stream and minimum revision")
    endpoint = Path(trust.load(directory, channel)["endpoint"])
    if inbox is not None:
        transfer.separate(directory, endpoint, inbox)
    packet = transfer.fetch(filename(channel), LIMIT, inbox=inbox, url=url, ca_file=ca_file)
    with transfer.locked(endpoint):
        policy = trust.load(directory, channel, endpoint)
        previous = policy.get("distribution")
        if enrolling:
            require(previous is None, "endpoint already follows a policy")
            require(authority not in trust.key_history(policy), "use a separate distribution authority")
        else:
            require(previous is not None, "enroll this endpoint before syncing")
            authority, stream, minimum = (previous[k] for k in ("authority", "stream", "revision"))
        issued = validate(packet, channel, authority, utcnow())
        require(packet["stream"] == stream, "wrong distribution stream")
        require(packet["revision"] >= minimum, "key policy rollback")
        digest = trust.fingerprint(packet)
        if previous:
            if packet["revision"] == minimum:
                require(digest == previous["digest"], "conflicting key policy revision")
                return result(packet, authority, "unchanged")
            require(issued > records.timestamp(previous["issued_at"]), "key policy time moved backwards")
        keys = reconcile(policy, packet)
        emergency = bool(set(keys["revoked"]) - set(policy["revoked"]))
        trust.replace_keys(policy, channel, endpoint, keys, emergency=emergency)
        policy["distribution"] = dict(authority=authority, stream=stream, revision=packet["revision"],
                                      issued_at=packet["issued_at"], digest=digest)
        records.save(directory / trust.POLICY, policy)
        return result(packet, authority, "enrolled" if enrolling else "updated")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("key_dir", type=Path)
    for action in ("init", "stage", "activate", "revoke", "renew", "enroll", "sync"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        cmd.add_argument("channel", choices=trust.CHANNELS)
        cmd.add_argument("directory", type=Path)
        if action in ("enroll", "sync"):
            source = cmd.add_mutually_exclusive_group(required=True)
            source.add_argument("--url")
            source.add_argument("--inbox", type=Path)
            cmd.add_argument("--ca-file", type=Path)
            if action == "enroll":
                cmd.add_argument("--authority-key", required=True)
                cmd.add_argument("--stream", required=True)
                cmd.add_argument("--min-revision", type=int, required=True)
        else:
            cmd.add_argument("--key-dir", type=Path, required=True)
            if action != "renew":
                cmd.add_argument("--public-key", required=True)
        if action in ("renew", "sync"):
            cmd.add_argument("--every-minutes", type=int)
    args = parser.parse_args()
    if args.action == "keygen":
        print(json.dumps(transfer.keygen(args.key_dir, KEY)))
        return 0
    interval = getattr(args, "every_minutes", None)
    if interval is not None and not 1 <= interval < 60:
        parser.error("use a polling interval of 1..59 minutes")
    if getattr(args, "ca_file", None) and not args.url:
        parser.error("--ca-file requires --url")
    channel = trust.CHANNELS[args.channel]
    while True:
        try:
            if args.action in ("enroll", "sync"):
                bootstrap = (dict(authority=args.authority_key, stream=args.stream, minimum=args.min_revision)
                             if args.action == "enroll" else {})
                output = sync(args.directory, channel, inbox=args.inbox, url=args.url, ca_file=args.ca_file, **bootstrap)
            else:
                output = publish(args.directory, channel, args.key_dir, args.action, getattr(args, "public_key", None))
        except transfer.ERRORS as error:
            output = dict(status="error", phase=args.action, reason=transfer.diagnostic(error))
        print(json.dumps(output, sort_keys=True), flush=True)
        if interval is None:
            return int(output["status"] == "error")
        time.sleep(interval * 60)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", phase="setup", reason=transfer.diagnostic(error))))
        sys.exit(1)
