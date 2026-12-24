#!/usr/bin/env python3
"""Distribute independently approved recovery changes through HTTPS or a private exchange."""
import argparse
import json
from pathlib import Path
import sys
import time

import backup_recovery as recovery
import backup_state as records
import backup_transfer as transfer
import backup_trust as trust
from backup_transfer import require

KEY = "recovery-approver.pem"
DOMAIN = b"SrvrAppRepo/recovery-feed/v1\0"
FIELDS = {"schema", "channel", "stream", "initial", "events"}
LIMIT = 512 * 1024
MAX_EVENTS = 256


def filename(channel):
    return channel.name + "-recovery.signed.json"


def prefix(packet, count):
    payload = {k: packet[k] for k in FIELDS}
    payload["events"] = packet["events"][:count]
    return trust.fingerprint(payload)


def verify(packet, channel, stream, approver, now):
    """Verify the complete history before allowing any local mutation."""
    require(trust.is_key(approver), "invalid recovery approver")
    transfer.verify(DOMAIN, packet, approver, FIELDS, "recovery feed")
    require(packet["channel"] == channel.name and trust.is_key(stream) and packet["stream"] == stream
            and trust.is_key(packet["initial"]) and isinstance(packet["events"], list)
            and len(packet["events"]) <= MAX_EVENTS, "invalid recovery feed scope or length")
    state = dict(recovery_key=packet["initial"])
    previous = None
    changes = []
    for event in packet["events"]:
        require(isinstance(event, dict) and trust.is_key(event.get("pin")), "invalid recovery event")
        issued = records.timestamp(event.get("issued_at"))
        require(issued <= now and (previous is None or issued > previous), "invalid recovery event time")
        previous = issued
        if event.get("action") == "revoke":
            require(set(event) == {"action", "pin", "issued_at"}, "invalid recovery revocation")
            recovery.revoke(state, event["pin"])
            changes.append(None)
        else:
            require(event.get("action") == "change"
                    and set(event) == {"action", "pin", "issued_at", "authority", "proof"}
                    and event["authority"] != approver, "invalid recovery change")
            # An archived proof had to be fresh at publication. A follower also
            # checks freshness against its own clock before installing a new pin.
            signed = recovery.verify_change(event["proof"], channel, stream, event["authority"], issued)
            recovery.apply_change(state, signed, event["pin"], reserved={approver})
            changes.append(signed)
    require(approver not in trust.recovery_keys(state), "use a separate approval key")
    return state, changes


def publish(directory, channel, key_dir, stream, action, pin, *, authority=None, change=None):
    transfer.separate(directory, key_dir, *([change] if change else []))
    key = transfer.signing_key(key_dir, KEY)
    approver = key.public_key().public_bytes_raw().hex()
    with transfer.locked(directory):
        path = directory / filename(channel)
        prior = records.read(path)
        now = recovery.utcnow()
        if action == "init":
            require(prior is None, "recovery feed already exists")
            payload = dict(schema=1, channel=channel.name, stream=stream, initial=pin, events=[])
        else:
            require(prior is not None, "missing recovery feed")
            verify(prior, channel, stream, approver, now)
            payload = {k: prior[k] for k in FIELDS}
            event = dict(action=action, pin=pin, issued_at=now.isoformat())
            if action == "change":
                require(change is not None, "missing recovery change")
                event.update(authority=authority, proof=records.read(change))
            payload["events"].append(event)
        packet = transfer.sign(DOMAIN, payload, key)
        require(len(json.dumps(packet, sort_keys=True).encode()) + 1 <= LIMIT, "recovery feed too large")
        verify(packet, channel, stream, approver, now)
        records.save(path, packet)
        return dict(status="published", channel=channel.name, stream=stream, approver=approver,
                    events=len(packet["events"]), digest=trust.fingerprint(packet))


def enroll(policy, state, packet, approver, digest):
    require("recovery_feed" not in policy, "already following recovery changes")
    require(digest == trust.fingerprint(packet), "wrong initial recovery feed digest")
    require(state.get("recovery_key") and state["recovery_key"] == policy.get("recovery_key"),
            "check the independently pinned current recovery key")
    # Preserve withdrawals for late joiners as well as local emergency decisions.
    revoked = set(policy.get("recovery_revoked", [])) | set(state.get("recovery_revoked", []))
    retired = set(policy.get("recovery_retired", [])) | set(state.get("recovery_retired", []))
    count = len(packet["events"])
    policy.update(recovery_retired=sorted(retired - revoked), recovery_revoked=sorted(revoked),
                  recovery_feed=dict(approver=approver, seen=count, applied=count, digest=prefix(packet, count)))


def advance(policy, packet, changes, now, confirm, reserved):
    feed = policy["recovery_feed"]
    events = packet["events"]
    require(len(events) >= feed["seen"] and prefix(packet, feed["seen"]) == feed["digest"],
            "recovery feed rollback or conflicting history")
    feed.update(seen=len(events), digest=prefix(packet, len(events)))
    status = "unchanged"
    for i in range(feed["applied"], len(events)):
        event, signed = events[i], changes[i]
        pin = event["pin"]
        if signed is None:
            if pin not in policy.get("recovery_revoked", []):
                recovery.revoke(policy, pin)
        elif policy.get("recovery_key") == pin and signed["previous"] in trust.recovery_keys(policy):
            # A local operator already applied this transition.
            pass
        else:
            require(signed["authority"] == policy["distribution"]["authority"], "unexpected online authority")
            # A pending emergency candidate may itself have been revoked while
            # this host was offline. Never ask an operator to trust that key.
            if signed["mode"] == "replace":
                following = next((e for e in events[i + 1:] if e["action"] == "change" or e["pin"] == pin), None)
                if following and following["action"] == "revoke":
                    require(policy.get("recovery_pending") == signed["previous"]
                            and pin not in trust.recovery_keys(policy), "unexpected recovery revocation")
                    policy["recovery_revoked"].append(pin)
                    policy["recovery_pending"] = pin
                    feed["applied"] = i + 1
                    status = "updated"
                    continue
            if now - records.timestamp(signed["issued_at"]) >= recovery.WINDOW:
                return "expired"
            if signed["mode"] == "replace":
                if confirm != pin:
                    return "confirmation-required"
                confirm = None
            recovery.apply_change(policy, signed, pin, reserved=reserved)
        feed["applied"] = i + 1
        status = "updated"
    if confirm is not None:
        return "no-replacement"
    return status


def sync(directory, channel, *, inbox=None, url=None, ca_file=None, approver=None, digest=None, confirm=None):
    endpoint = Path(trust.load(directory, channel)["endpoint"])
    if inbox is not None:
        transfer.separate(directory, endpoint, inbox)
    packet = transfer.fetch(filename(channel), LIMIT, inbox=inbox, url=url, ca_file=ca_file)
    with transfer.locked(endpoint):
        policy = trust.load(directory, channel, endpoint)
        online = policy.get("distribution")
        require(online, "enroll in transfer key distribution first")
        before = policy.get("recovery_feed", {}).copy()
        enrolling = approver is not None
        if not enrolling:
            require("recovery_feed" in policy, "enroll in recovery distribution first")
            approver = policy["recovery_feed"]["approver"]
        now = recovery.utcnow()
        state, changes = verify(packet, channel, online["stream"], approver, now)
        reserved = trust.key_history(policy).union(online.get("former", []), [online["authority"]])
        require(approver not in reserved and trust.recovery_keys(state).isdisjoint(reserved),
                "use separate transfer, authority and recovery keys")
        if enrolling:
            enroll(policy, state, packet, approver, digest)
            status = "enrolled"
        else:
            status = advance(policy, packet, changes, now, confirm, reserved)
        trust.recovery_keys(policy)
        progress = policy["recovery_feed"]
        if progress != before:
            policy["revision"] += 1
            records.save(directory / trust.POLICY, policy)
        return dict(status=status, channel=channel.name, seen=progress["seen"], applied=progress["applied"],
                    digest=trust.fingerprint(packet),
                    recovery_key=policy.get("recovery_key"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("directory", type=Path)
    for action in ("init", "change", "revoke", "enroll", "sync"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        cmd.add_argument("channel", choices=trust.CHANNELS)
        cmd.add_argument("directory", type=Path, help="private feed directory or endpoint trust directory")
        if action in ("enroll", "sync"):
            source = cmd.add_mutually_exclusive_group(required=True)
            source.add_argument("--inbox", type=Path)
            source.add_argument("--url")
            cmd.add_argument("--ca-file", type=Path)
            if action == "enroll":
                cmd.add_argument("--approver-key", required=True)
                cmd.add_argument("--digest", required=True)
            else:
                mode = cmd.add_mutually_exclusive_group()
                mode.add_argument("--every-minutes", type=int)
                mode.add_argument("--confirm-next-key", help="independent emergency successor pin for one pass")
        else:
            cmd.add_argument("--stream", required=True)
            cmd.add_argument("--key-dir", type=Path, required=True)
            if action == "change":
                cmd.add_argument("--authority-key", required=True)
                cmd.add_argument("--next-key", required=True, dest="pin")
                cmd.add_argument("--change", type=Path, required=True)
            else:
                cmd.add_argument("--recovery-key", required=True, dest="pin")
    args = parser.parse_args()
    if args.action == "keygen":
        print(json.dumps(transfer.keygen(args.directory, KEY)))
        return 0
    interval = getattr(args, "every_minutes", None)
    if interval is not None and not 1 <= interval < 1440:
        parser.error("use a polling interval of 1..1439 minutes")
    if getattr(args, "ca_file", None) and not args.url:
        parser.error("--ca-file requires --url")
    channel = trust.CHANNELS[args.channel]
    while True:
        try:
            if args.action in ("enroll", "sync"):
                options = (dict(approver=args.approver_key, digest=args.digest) if args.action == "enroll"
                           else dict(confirm=args.confirm_next_key))
                result = sync(args.directory, channel, inbox=args.inbox, url=args.url, ca_file=args.ca_file, **options)
            else:
                result = publish(args.directory, channel, args.key_dir, args.stream, args.action, args.pin,
                                 authority=getattr(args, "authority_key", None), change=getattr(args, "change", None))
        except transfer.ERRORS as error:
            result = dict(status="error", phase=args.action, reason=transfer.diagnostic(error))
        print(json.dumps(result, sort_keys=True), flush=True)
        if interval is None:
            return int(result["status"] in ("error", "expired", "confirmation-required", "no-replacement"))
        time.sleep(interval * 60)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", phase="setup", reason=transfer.diagnostic(error))))
        sys.exit(1)
