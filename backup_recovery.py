#!/usr/bin/env python3
"""Change a distribution recovery pin with separate offline and endpoint steps."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

import backup_state as records
import backup_transfer as transfer
import backup_trust as trust
from backup_transfer import require

KEY = "transfer-recovery.pem"
REQUEST = b"SrvrAppRepo/recovery-key-request/v1\0"
ENDORSEMENT = b"SrvrAppRepo/recovery-key-endorsement/v1\0"
FIELDS = {"schema", "mode", "channel", "stream", "authority", "previous", "successor", "issued_at"}
WINDOW = timedelta(days=1)


def utcnow():
    return datetime.now(timezone.utc)


def check_request(request, channel, stream, authority, now, *, fresh=True):
    require(isinstance(request, dict) and trust.is_key(request.get("successor")), "missing recovery request")
    successor = request["successor"]
    transfer.verify(REQUEST, request, successor, FIELDS, "recovery request")
    require(request["channel"] == channel.name and request["stream"] == stream and trust.is_key(stream)
            and request["authority"] == authority and trust.is_key(authority)
            and request["mode"] in ("rotate", "replace") and trust.is_key(request["previous"])
            and len({authority, request["previous"], successor}) == 3, "wrong recovery request scope or key")
    age = now - records.timestamp(request["issued_at"])
    require(age >= timedelta(0) and (not fresh or age < WINDOW), "expired or future recovery request")


def read_change(path, channel, stream, authority, now, *, fresh=True):
    return verify_change(records.read(path), channel, stream, authority, now, fresh=fresh)


def verify_change(change, channel, stream, authority, now, *, fresh=True):
    require(isinstance(change, dict) and change, "missing recovery change")
    request = change.get("request", change)
    check_request(request, channel, stream, authority, now, fresh=fresh)
    if request["mode"] == "rotate":
        transfer.verify(ENDORSEMENT, change, request["previous"], {"schema", "request"}, "recovery endorsement")
    else:
        require(request is change, "unexpected emergency endorsement")
    return request


def check_history(paths, channel, packet, recovery, successor, now):
    """Connect the last online handoff to today's independently supplied recovery pin."""
    prior = packet.get("handoff")
    if not prior or prior["recovery_key"] == recovery:
        require(not paths, "unexpected recovery change")
        return
    require(paths, "supply the recovery changes since the last authority handoff")
    current = prior["recovery_key"]
    used = {current}
    reserved = trust.key_history(packet).union(prior["former"])
    for path in paths:
        change = read_change(path, channel, packet["stream"], prior["successor"], now, fresh=False)
        require(change["previous"] == current and change["successor"] not in used
                and change["successor"] not in reserved,
                "inconsistent recovery history or reused key")
        current = change["successor"]
        used.add(current)
    require(current == recovery, "wrong offline recovery key")
    require(trust.is_key(successor) and successor not in used, "cannot reuse a recovery key as authority")


def request(channel, key_dir, stream, authority, previous, output, *, emergency=False):
    transfer.separate(key_dir, output)
    key = transfer.signing_key(key_dir, KEY)
    now = utcnow()
    payload = dict(schema=1, mode="replace" if emergency else "rotate", channel=channel.name, stream=stream,
                   authority=authority, previous=previous, successor=key.public_key().public_bytes_raw().hex(),
                   issued_at=now.isoformat())
    signed = transfer.sign(REQUEST, payload, key)
    check_request(signed, channel, stream, authority, now)
    require(not output.exists(), "recovery request already exists")
    records.save(output, signed)
    return dict(status="requested", **payload)


def endorse(channel, key_dir, stream, authority, successor, source, output):
    transfer.separate(key_dir, source, output)
    key = transfer.signing_key(key_dir, KEY)
    signed = records.read(source)
    check_request(signed, channel, stream, authority, utcnow())
    require(signed["mode"] == "rotate" and signed["successor"] == successor
            and signed["previous"] == key.public_key().public_bytes_raw().hex(), "unexpected recovery key pair")
    require(not output.exists(), "recovery change already exists")
    records.save(output, transfer.sign(ENDORSEMENT, dict(schema=1, request=signed), key))
    return dict(status="endorsed", previous=signed["previous"], successor=successor)


def revoke(policy, pin):
    require(trust.is_key(pin), "invalid recovery key")
    if pin == policy.get("recovery_key"):
        policy["recovery_pending"] = policy.pop("recovery_key")
    else:
        require(pin in policy.get("recovery_retired", []), "unknown or already revoked recovery key")
        policy["recovery_retired"].remove(pin)
    policy.setdefault("recovery_revoked", []).append(pin)


def apply_change(policy, signed, pin, *, reserved):
    """Apply a verified request after independent selection of the successor."""
    require(pin == signed["successor"], "replacement does not match independent pin")
    require(pin not in trust.recovery_keys(policy) and pin not in reserved,
            "cannot reuse a recovery, authority or transfer key")
    previous = signed["previous"]
    if signed["mode"] == "rotate":
        require(policy.get("recovery_key") == previous, "wrong current recovery key")
        policy.setdefault("recovery_retired", []).append(previous)
        status = "rotated"
    else:
        require(policy.get("recovery_pending") == previous, "revoke the old recovery key first")
        del policy["recovery_pending"]
        status = "replaced"
    policy["recovery_key"] = pin
    return status


def update(directory, channel, authority, pin, *, change=None):
    """Only a local operator can revoke or select a replacement recovery key."""
    endpoint = Path(trust.load(directory, channel)["endpoint"])
    with transfer.locked(endpoint):
        policy = trust.load(directory, channel, endpoint)
        feed = policy.get("distribution")
        require(feed and feed["authority"] == authority, "unexpected current authority")
        if change is None:
            revoke(policy, pin)
            status = "revoked"
        else:
            signed = read_change(change, channel, feed["stream"], authority, utcnow())
            status = apply_change(policy, signed, pin, reserved=trust.key_history(policy).union(feed.get("former", [])))
        policy["revision"] += 1
        records.save(directory / trust.POLICY, policy)
        return dict(status=status, channel=channel.name, stream=feed["stream"], revision=policy["revision"],
                    recovery_key=policy.get("recovery_key"), recovery_revoked=policy.get("recovery_revoked", []))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("request", "endorse", "apply", "revoke"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        cmd.add_argument("channel", choices=trust.CHANNELS)
        cmd.add_argument("--authority-key", required=True)
        if action in ("request", "endorse"):
            cmd.add_argument("--key-dir", type=Path, required=True)
            cmd.add_argument("--stream", required=True)
            cmd.add_argument("--output", type=Path, required=True)
        else:
            cmd.add_argument("directory", type=Path, help="endpoint trust directory")
        if action in ("request", "revoke"):
            cmd.add_argument("--recovery-key", required=True, help="old recovery pin")
        else:
            cmd.add_argument("--next-key", required=True, help="independently verified successor pin")
        if action == "request":
            cmd.add_argument("--emergency", action="store_true", help="replace an explicitly revoked key")
        if action == "endorse":
            cmd.add_argument("--request", type=Path, required=True)
        if action == "apply":
            cmd.add_argument("--change", type=Path, required=True)
    args = parser.parse_args()
    channel = trust.CHANNELS[args.channel]
    if args.action == "request":
        return request(channel, args.key_dir, args.stream, args.authority_key, args.recovery_key, args.output,
                       emergency=args.emergency)
    if args.action == "endorse":
        return endorse(channel, args.key_dir, args.stream, args.authority_key, args.next_key, args.request, args.output)
    if args.action == "revoke":
        return update(args.directory, channel, args.authority_key, args.recovery_key)
    return update(args.directory, channel, args.authority_key, args.next_key, change=args.change)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", reason=transfer.diagnostic(error))))
        sys.exit(1)
