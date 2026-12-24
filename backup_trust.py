#!/usr/bin/env python3
"""Manage a local transfer pin set, separately for each channel and endpoint."""
import argparse
from dataclasses import dataclass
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


def load(directory, channel, endpoint=None):
    require(private_path(directory, directory=True), "missing private transfer trust directory")
    policy = records.read(directory / POLICY)
    require(policy and policy.get("channel") == channel.name and is_key(policy.get("enrollment"))
            and isinstance(policy.get("endpoint"), str) and Path(policy["endpoint"]).is_absolute()
            and type(policy.get("revision")) is int and policy["revision"] > 0
            and "active" in policy and "staged" in policy and type(policy.get("established")) is bool
            and isinstance(policy.get("retired"), list) and isinstance(policy.get("revoked"), list),
            "invalid transfer trust policy or channel")
    if endpoint is not None:
        require(str(endpoint.resolve()) == policy["endpoint"], "wrong transfer trust endpoint")
        require(records.read(marker(endpoint, channel)) == dict(schema=1, enrollment=policy["enrollment"]),
                "missing or mismatched transfer enrollment")
    keys = [k for k in (policy["active"], policy["staged"]) if k is not None]
    keys += policy["retired"] + policy["revoked"]
    require(keys and all(is_key(k) for k in keys) and len(set(keys)) == len(keys), "invalid transfer key history")
    checkpoint = policy.get("checkpoint")
    if checkpoint is not None:
        require(isinstance(checkpoint, dict) and is_key(checkpoint.get("digest"))
                and checkpoint.get("key") in policy["retired"] + policy["revoked"], "invalid transfer checkpoint")
    return policy


def signer(policy, packet, *, previous=False):
    """Only the exact local pre-rotation packet can serve as a retired ordering checkpoint."""
    channel = CHANNELS[policy["channel"]]
    keys = [policy["active"], policy["staged"]] if policy["active"] else []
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


def signing_pin(trust_dir, channel, endpoint, public):
    if trust_dir is None:
        require_unmanaged(endpoint, channel)
        return public
    policy = load(trust_dir, channel, endpoint)
    require(policy["active"] == public, "private signing key is not active")
    return trust_dir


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
        try:
            packet = records.read(endpoint / channel.packet)
            if packet is None:
                return dict(policy, packet_status="missing", packet_key=None)
            key = signer(policy, packet)
        except transfer.ERRORS:
            return dict(policy, packet_status="unverified", packet_key=None)
        return dict(policy, packet_status="signed", packet_key=key)


def update(directory, channel, action, public):
    require(is_key(public), "invalid transfer pin")
    endpoint = Path(load(directory, channel)["endpoint"])
    with transfer.locked(endpoint):
        policy = load(directory, channel, endpoint)
        active, staged = policy["active"], policy["staged"]
        if action == "stage":
            require(not staged, "a successor is already staged")
            require(public != active and public not in policy["revoked"] + policy["retired"],
                    "cannot reuse an active, retired or revoked key")
            policy["staged"] = public
        elif action in ("activate", "revoke"):
            if action == "activate":
                require(staged == public, "activate the staged key by its full pin")
                departing = active
            else:
                require(public in (active, staged) or public in policy["retired"], "unknown or already revoked pin")
                departing = public
            # Retain only a digest of the old packet for progress comparisons.
            # Damaged local data must never prevent emergency revocation.
            if departing and departing in (active, staged):
                try:
                    packet = records.read(endpoint / channel.packet)
                    require(packet is not None or not policy["established"], "missing transfer ordering checkpoint")
                    if packet is not None and signer(policy, packet, previous=True) == departing:
                        policy["checkpoint"] = dict(key=departing, digest=fingerprint(packet))
                except transfer.ERRORS:
                    if action != "revoke":
                        raise
            if action == "activate":
                if active:
                    policy["retired"].append(active)
                policy.update(active=public, staged=None)
            else:
                if public == active:
                    policy["active"] = None
                elif public == staged:
                    policy["staged"] = None
                else:
                    policy["retired"].remove(public)
                policy["revoked"].append(public)
        else:
            raise ValueError("unknown transfer trust action")
        policy["revision"] += 1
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
