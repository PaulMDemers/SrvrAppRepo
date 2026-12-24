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
ROTATED_DOMAIN = b"SrvrAppRepo/transfer-key-policy/v2\0"
APPROVAL_DOMAIN = b"SrvrAppRepo/transfer-authority-handoff/v1\0"
APPROVAL_FIELDS = frozenset(("schema", "channel", "stream", "former", "successor", "recovery_key",
                             "mode", "last_recovery", "revision", "checkpoint", "issued_at"))
FIELDS = frozenset(("schema", "channel", "stream", "revision", "issued_at", *trust.KEY_FIELDS))
LIMIT = 256 * 1024


def utcnow():
    return datetime.now(timezone.utc)


def filename(channel):
    return channel.name + "-keys.signed.json"


def check_approval(approval, channel, recovery, now):
    require(trust.is_key(recovery), "missing recovery pin")
    transfer.verify(APPROVAL_DOMAIN, approval, recovery, APPROVAL_FIELDS, "authority approval")
    former = approval["former"]
    require(approval["recovery_key"] == recovery and approval["channel"] == channel.name
            and trust.is_key(approval["stream"]) and trust.is_key(approval["checkpoint"])
            and approval["mode"] in ("rotate", "recover")
            and type(approval["revision"]) is int and approval["revision"] > 1
            and isinstance(former, list) and former and all(trust.is_key(k) for k in former)
            and type(approval["last_recovery"]) is int and 0 <= approval["last_recovery"] <= len(former)
            and (approval["mode"] == "recover") == (approval["last_recovery"] == len(former))
            and trust.is_key(approval["successor"])
            and len(set(former + [approval["successor"], recovery])) == len(former) + 2,
            "invalid authority handoff or reused authority")
    issued = records.timestamp(approval["issued_at"])
    require(issued <= now, "future authority handoff")
    return issued


def validate(packet, channel, authority, now, *, fresh=True):
    rotated = isinstance(packet, dict) and "handoff" in packet
    transfer.verify(ROTATED_DOMAIN if rotated else DOMAIN, packet, authority,
                    FIELDS | {"handoff"} if rotated else FIELDS, "key policy")
    require(packet["channel"] == channel.name and trust.is_key(packet["stream"])
            and type(packet["revision"]) is int and packet["revision"] > 0, "invalid distribution channel or revision")
    keys = trust.key_history(packet)
    require(authority not in keys, "use a separate distribution authority")
    issued = records.timestamp(packet["issued_at"])
    if rotated:
        approval = packet["handoff"]
        require(isinstance(approval, dict), "invalid authority handoff")
        approved = check_approval(approval, channel, approval.get("recovery_key"), now)
        require(approval["successor"] == authority and approval["stream"] == packet["stream"]
                and approval["revision"] <= packet["revision"] and approved <= issued
                and not keys.intersection(approval["former"] + [approval["recovery_key"]]),
                "policy does not match authority handoff")
    require(issued <= now, "future key policy")
    require(not fresh or now - issued < trust.MAX_POLICY_AGE, "expired key policy")
    return issued


def result(packet, authority, status):
    return dict(status=status, channel=packet["channel"], authority=authority, stream=packet["stream"],
                revision=packet["revision"], issued_at=packet["issued_at"], digest=trust.fingerprint(packet))


def sign_and_save(path, channel, payload, key, now):
    authority = key.public_key().public_bytes_raw().hex()
    payload["issued_at"] = now.isoformat()
    packet = transfer.sign(ROTATED_DOMAIN if "handoff" in payload else DOMAIN, payload, key)
    validate(packet, channel, authority, now)
    require(len(json.dumps(packet, sort_keys=True).encode()) + 1 <= LIMIT, "key policy too large")
    records.save(path, packet)
    return result(packet, authority, "published")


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
            payload = {k: v for k, v in previous.items() if k != "signature"}
            if action != "renew":
                payload.update(trust.change_keys(previous, action, public))
            payload["revision"] += 1
        return sign_and_save(path, channel, payload, key, now)


def reconcile(policy, packet, *, recovering=False):
    """Catch up across missed revisions without undoing local revocations."""
    known = trust.key_history(packet)
    revoked = set(packet["revoked"]) | set(policy["revoked"])
    live_keys = {policy["active"], policy["staged"]} - {None}
    if recovering:
        # Hosts may have received untrusted pins after the recovery snapshot.
        revoked.update(live_keys)
    else:
        require(live_keys <= known, "key policy omitted a live pin")
    retired = (set(packet["retired"]) | set(policy["retired"])) - revoked

    def live(pin):
        require(pin not in retired, "cannot restore a retired key")
        return None if pin in revoked else pin

    return dict(active=live(packet["active"]), staged=live(packet["staged"]),
                retired=sorted(retired), revoked=sorted(revoked))


def check_successor(policy, previous, packet, channel, now):
    """A new authority must have offline approval rooted in a local, independent pin."""
    approval = packet.get("handoff") if isinstance(packet, dict) else None
    if approval is None or trust.fingerprint(approval) == previous.get("handoff"):
        require(not previous.get("blocked"), "authority blocked pending recovery")
        require(approval is not None or "handoff" not in previous, "missing authority handoff")
        return previous["authority"], False
    changes = policy.get("recovery_feed")
    require(not changes or changes["applied"] == changes["seen"], "unresolved recovery key changes")
    check_approval(approval, channel, policy.get("recovery_key"), now)
    # The offline signer authenticates the entire lineage. An offline endpoint
    # must still invalidate old pins if it skipped recovery and a later rotation.
    lineage = previous.get("former", []) + [previous["authority"]]
    require(approval["former"][:len(lineage)] == lineage
            and approval["stream"] == previous["stream"] and approval["revision"] > previous["revision"],
            "unexpected authority history or revision")
    recovering = approval["last_recovery"] >= len(lineage)
    require(recovering or not previous.get("blocked"), "authority blocked pending recovery")
    if not recovering and approval["revision"] == previous["revision"] + 1:
        require(approval["checkpoint"] == previous["digest"], "conflicting authority checkpoint")
    return approval["successor"], recovering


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
        now = utcnow()
        recovering = False
        if enrolling:
            require(previous is None, "endpoint already follows a policy")
            require(authority not in trust.key_history(policy), "use a separate distribution authority")
        else:
            require(previous is not None, "enroll this endpoint before syncing")
            stream, minimum = previous["stream"], previous["revision"]
            authority, recovering = check_successor(policy, previous, packet, channel, now)
        issued = validate(packet, channel, authority, now)
        local_keys = trust.key_history(policy)
        offline = trust.recovery_keys(policy)
        require(authority not in local_keys and offline.isdisjoint(trust.key_history(packet) | {authority}),
                "authority and transfer keys must be separate")
        if "handoff" in packet:
            approval = packet["handoff"]
            require(offline.isdisjoint(approval["former"])
                    and not local_keys.intersection(approval["former"] + [approval["recovery_key"]]),
                    "authority and transfer keys must be separate")
        require(packet["stream"] == stream, "wrong distribution stream")
        require(packet["revision"] >= minimum, "key policy rollback")
        digest = trust.fingerprint(packet)
        if previous:
            if packet["revision"] == minimum:
                require(digest == previous["digest"], "conflicting key policy revision")
                return result(packet, authority, "unchanged")
            require(issued > records.timestamp(previous["issued_at"]), "key policy time moved backwards")
        keys = reconcile(policy, packet, recovering=recovering)
        emergency = recovering or bool(set(keys["revoked"]) - set(policy["revoked"]))
        trust.replace_keys(policy, channel, endpoint, keys, emergency=emergency)
        policy["distribution"] = dict(authority=authority, stream=stream, revision=packet["revision"],
                                      issued_at=packet["issued_at"], digest=digest)
        if "handoff" in packet:
            policy["distribution"].update(former=approval["former"], handoff=trust.fingerprint(approval))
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
