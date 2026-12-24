#!/usr/bin/env python3
"""Manage a local transfer pin set, separately for each channel and endpoint."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sys

import backup_state as records
import backup_transfer as transfer
from backup_transfer import PUBLIC, require
from release_monitor import private_path

POLICY = "transfer-trust.json"
MAX_POLICY_AGE = timedelta(hours=1)
KEY_FIELDS = ("active", "staged", "retired", "revoked")


@dataclass(frozen=True)
class Channel:
    name: str
    packet: str
    domain: bytes
    fields: frozenset


STATUS = Channel("status", "offsite-drill.signed.json", b"SrvrAppRepo/offsite-drill-status/v1\0",
                 frozenset(("schema", "issued_at", "report")))
RECEIPTS = Channel("receipts", "backup-receipts.signed.json", b"SrvrAppRepo/backup-receipts/v1\0",
                   frozenset(("schema", "issued_at", "captured_at", "drilled_at", "latest", "receipts")))
CHANNELS = {channel.name: channel for channel in (STATUS, RECEIPTS)}


def is_key(value):
    return isinstance(value, str) and PUBLIC.fullmatch(value) is not None


def valid_pin(value):
    return isinstance(value, Path) or is_key(value)


def fingerprint(packet):
    return hashlib.sha256(json.dumps(packet, sort_keys=True, allow_nan=False).encode()).hexdigest()


def marker(endpoint, channel):
    return endpoint / (".managed-" + channel.name + ".json")


def require_unmanaged(endpoint, channel):
    require(not private_path(marker(endpoint, channel)), "enrolled endpoint requires a trust directory")


def key_history(policy):
    require("active" in policy and "staged" in policy
            and isinstance(policy.get("retired"), list) and isinstance(policy.get("revoked"), list),
            "invalid transfer key set")
    keys = [k for k in (policy["active"], policy["staged"]) if k is not None]
    keys += policy["retired"] + policy["revoked"]
    require(keys and all(is_key(k) for k in keys) and len(set(keys)) == len(keys), "invalid transfer key history")
    return set(keys)


def distribution_current(policy):
    if "distribution" not in policy:
        return True
    if policy["distribution"].get("blocked"):
        return False
    age = datetime.now(timezone.utc) - records.timestamp(policy["distribution"]["issued_at"])
    return timedelta(0) <= age < MAX_POLICY_AGE


def recovery_keys(policy):
    """Include withdrawn pins so a later policy cannot reuse them in another role."""
    retired, revoked = policy.get("recovery_retired", []), policy.get("recovery_revoked", [])
    require(isinstance(retired, list) and isinstance(revoked, list), "invalid recovery history")
    pins = retired + revoked
    if "recovery_key" in policy:
        pins.append(policy["recovery_key"])
        require("recovery_pending" not in policy, "conflicting recovery state")
    elif pins or "recovery_pending" in policy:
        require(policy.get("recovery_pending") in revoked, "missing recovery revocation")
    if "recovery_feed" in policy:
        feed = policy["recovery_feed"]
        require(pins and isinstance(feed, dict) and is_key(feed.get("approver")) and is_key(feed.get("digest"))
                and type(feed.get("seen")) is int and type(feed.get("applied")) is int
                and 0 <= feed["applied"] <= feed["seen"], "invalid recovery distribution state")
        pins.append(feed["approver"])
    require(all(is_key(k) for k in pins) and len(set(pins)) == len(pins), "invalid recovery history")
    return set(pins)


def load(directory, channel, endpoint=None):
    require(private_path(directory, directory=True), "missing private transfer trust directory")
    policy = records.read(directory / POLICY)
    require(policy and policy.get("channel") == channel.name and is_key(policy.get("enrollment"))
            and isinstance(policy.get("endpoint"), str) and Path(policy["endpoint"]).is_absolute()
            and type(policy.get("revision")) is int and policy["revision"] > 0
            and type(policy.get("established")) is bool,
            "invalid transfer trust policy or channel")
    if endpoint is not None:
        require(str(endpoint.resolve()) == policy["endpoint"], "wrong transfer trust endpoint")
        require(records.read(marker(endpoint, channel)) == dict(schema=1, enrollment=policy["enrollment"]),
                "missing or mismatched transfer enrollment")
    keys = key_history(policy)
    if "distribution" in policy:
        feed = policy["distribution"]
        require(isinstance(feed, dict) and is_key(feed.get("authority")) and feed["authority"] not in keys
                and is_key(feed.get("stream")) and is_key(feed.get("digest"))
                and type(feed.get("revision")) is int and feed["revision"] > 0, "invalid distribution state")
        records.timestamp(feed.get("issued_at"))
        history = feed.get("former", [])
        require(isinstance(history, list) and all(is_key(k) for k in history)
                and len(set(history)) == len(history) and feed["authority"] not in history
                and not keys.intersection(history) and type(feed.get("blocked", False)) is bool
                and (not history or is_key(feed.get("handoff"))), "invalid authority history")
        require(recovery_keys(policy).isdisjoint(keys.union(history, [feed["authority"]])),
                "invalid recovery key")
    checkpoint = policy.get("checkpoint")
    if checkpoint is not None:
        require(isinstance(checkpoint, dict) and is_key(checkpoint.get("digest"))
                and checkpoint.get("key") in policy["retired"] + policy["revoked"], "invalid transfer checkpoint")
    return policy


def signer(policy, packet, *, previous=False):
    """Only the exact local pre-rotation packet can serve as a retired ordering checkpoint."""
    channel = CHANNELS[policy["channel"]]
    if not previous:
        require(distribution_current(policy), "transfer key policy is not current")
    keys = [policy["active"], policy["staged"]] if policy["active"] or previous else []
    checkpoint = policy.get("checkpoint")
    if previous and checkpoint and fingerprint(packet) == checkpoint["digest"]:
        keys.append(checkpoint["key"])
    for key in keys:
        if key:
            try:
                transfer.verify(channel.domain, packet, key, channel.fields, channel.name)
            except transfer.TransferError:
                continue
            return key
    raise transfer.TransferError("no trusted signing key for this packet")


def current_key(pin, channel, endpoint, packet):
    if isinstance(pin, Path):
        return signer(load(pin, channel, endpoint), packet)
    require_unmanaged(endpoint, channel)
    return pin


def signing_material(trust_dir, channel, endpoint, filename, key_dir, keyring_dir):
    """Select only the active private key while holding the outbox lock."""
    if trust_dir is None:
        require_unmanaged(endpoint, channel)
        require(keyring_dir is None, "a keyring requires a trust directory")
    else:
        policy = load(trust_dir, channel, endpoint)
        require(distribution_current(policy), "transfer key policy is not current")
        require(policy["active"], "no active private signing key")
        if keyring_dir is not None:
            transfer.separate(trust_dir, keyring_dir)
            require(private_path(keyring_dir, directory=True), "expected a private keyring")
            key_dir = keyring_dir / policy["active"]
    key = transfer.signing_key(key_dir, filename)
    public = key.public_key().public_bytes_raw().hex()
    if trust_dir is not None:
        require(policy["active"] == public, "private signing key is not active")
    return key, public, trust_dir or public


def previous_key(pin, channel, endpoint, packet, incoming):
    """Called under the endpoint lock, before replacing an accepted file."""
    if not isinstance(pin, Path):
        return pin
    policy = load(pin, channel, endpoint)
    if packet is None:
        require(not policy["established"] and not policy.get("checkpoint"), "missing transfer ordering checkpoint")
        return None
    old = signer(policy, packet, previous=True)
    require(not (old == policy["staged"] and incoming == policy["active"]),
            "cannot switch back from the staged signer")
    return old


def save_packet(pin, channel, endpoint, packet):
    """Under the endpoint lock, replace the packet before retiring its old checkpoint."""
    policy = load(pin, channel, endpoint) if isinstance(pin, Path) else None
    records.save(endpoint / channel.packet, packet)
    if policy and (not policy["established"] or "checkpoint" in policy):
        policy["established"] = True
        policy.pop("checkpoint", None)
        records.save(pin / POLICY, policy)


def initialize(directory, channel, endpoint, public):
    require(is_key(public), "invalid initial pin")
    transfer.separate(directory, endpoint)
    with transfer.locked(endpoint):
        require_unmanaged(endpoint, channel)
        policy = dict(schema=1, channel=channel.name, enrollment=secrets.token_hex(32),
                      endpoint=str(endpoint.resolve()), revision=1,
                      active=public, staged=None, retired=[], revoked=[])
        packet = records.read(endpoint / channel.packet)
        policy["established"] = packet is not None
        if packet is not None:
            signer(policy, packet)
        directory.mkdir(mode=0o700)
        records.save(directory / POLICY, policy)
        records.sync_directory(directory.parent)
        records.save(marker(endpoint, channel), dict(schema=1, enrollment=policy["enrollment"]))
        return policy


def show(directory, channel):
    """Identify the locally stored signer without treating a checkpoint as trusted."""
    endpoint = Path(load(directory, channel)["endpoint"])
    with transfer.locked(endpoint):
        policy = load(directory, channel, endpoint)
        if "distribution" in policy:
            policy["distribution_current"] = distribution_current(policy)
        try:
            packet = records.read(endpoint / channel.packet)
            if packet is None:
                return dict(policy, packet_status="missing", packet_key=None)
            key = signer(policy, packet)
        except transfer.ERRORS:
            return dict(policy, packet_status="unverified", packet_key=None)
        return dict(policy, packet_status="signed", packet_key=key)


def change_keys(policy, action, public):
    """Compute a key transition for a local endpoint or distribution authority."""
    require(is_key(public), "invalid transfer pin")
    active, staged = policy["active"], policy["staged"]
    keys = dict(active=active, staged=staged, retired=list(policy["retired"]), revoked=list(policy["revoked"]))
    if action == "stage":
        require(not staged, "a successor is already staged")
        require(public not in key_history(policy), "cannot reuse an active, retired or revoked key")
        keys["staged"] = public
    elif action == "activate":
        require(staged == public, "activate the staged key by its full pin")
        if active:
            keys["retired"].append(active)
        keys.update(active=public, staged=None)
    elif action == "revoke":
        require(public in (active, staged) or public in keys["retired"], "unknown or already revoked pin")
        if public == active:
            keys["active"] = None
        elif public == staged:
            keys["staged"] = None
        else:
            keys["retired"].remove(public)
        keys["revoked"].append(public)
    else:
        raise ValueError("unknown transfer trust action")
    return keys


def replace_keys(policy, channel, endpoint, keys, *, emergency=False):
    """Keep the old ordering checkpoint when a live pin leaves the set."""
    departing = {policy["active"], policy["staged"]} - {None, keys["active"], keys["staged"]}
    if departing:
        try:
            packet = records.read(endpoint / channel.packet)
            require(packet is not None or not policy["established"], "missing transfer ordering checkpoint")
            if packet is not None:
                old = signer(policy, packet, previous=True)
                if old in departing:
                    policy["checkpoint"] = dict(key=old, digest=fingerprint(packet))
        except transfer.ERRORS:
            # Damaged local data must never prevent emergency revocation.
            if not emergency:
                raise
    policy.update(keys)
    policy["revision"] += 1


def update(directory, channel, action, public):
    endpoint = Path(load(directory, channel)["endpoint"])
    with transfer.locked(endpoint):
        policy = load(directory, channel, endpoint)
        require("distribution" not in policy or action == "revoke", "change keys at the distribution authority")
        keys = change_keys(policy, action, public)
        replace_keys(policy, channel, endpoint, keys, emergency=action == "revoke")
        records.save(directory / POLICY, policy)
        return policy


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "show", "stage", "activate", "revoke"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        cmd.add_argument("channel", choices=CHANNELS)
        cmd.add_argument("directory", type=Path)
        if action == "init":
            cmd.add_argument("--packet-dir", type=Path, required=True)
        if action != "show":
            cmd.add_argument("--public-key", required=True)
    args = parser.parse_args()
    channel = CHANNELS[args.channel]
    if args.action == "init":
        policy = initialize(args.directory, channel, args.packet_dir, args.public_key)
    elif args.action == "show":
        policy = show(args.directory, channel)
    else:
        policy = update(args.directory, channel, args.action, args.public_key)
    print(json.dumps(policy, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", reason=transfer.diagnostic(error))))
        sys.exit(1)
