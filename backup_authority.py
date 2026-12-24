#!/usr/bin/env python3
"""Approve distribution authority changes offline and install them on a clean host."""
import argparse
import json
from pathlib import Path
import sys

import backup_distribution as feed
import backup_recovery
import backup_state as records
import backup_transfer as transfer
import backup_trust as trust
from backup_transfer import require

KEY = backup_recovery.KEY


def configure(directory, channel, authority, *, recovery=None):
    """Pin the offline key once or suspend the current online authority."""
    endpoint = Path(trust.load(directory, channel)["endpoint"])
    with transfer.locked(endpoint):
        policy = trust.load(directory, channel, endpoint)
        current = policy.get("distribution")
        require(current and current["authority"] == authority, "unexpected current authority")
        if recovery is None:
            current["blocked"] = True
            status = "blocked"
        else:
            require(trust.is_key(recovery) and recovery != authority and recovery not in current.get("former", [])
                    and recovery not in trust.key_history(policy), "use a separate offline recovery key")
            require("recovery_key" not in policy, "recovery key already pinned")
            require(not trust.recovery_keys(policy), "replace the revoked recovery key with backup_recovery.py")
            policy["recovery_key"] = recovery
            status = "pinned"
        policy["revision"] += 1
        records.save(directory / trust.POLICY, policy)
        return dict(status=status, channel=channel.name, authority=authority, stream=current["stream"],
                    revision=current["revision"], recovery_key=policy.get("recovery_key"))


def check_source(packet, channel, authority, stream, digest, now, *, recovering):
    require(trust.is_key(authority) and packet is not None, "missing source policy or authority")
    issued = feed.validate(packet, channel, authority, now, fresh=not recovering)
    require(packet["stream"] == stream and trust.fingerprint(packet) == digest,
            "source differs from independently verified checkpoint")
    return issued


def approve(directory, channel, key_dir, authority, successor, stream, digest, output, *, recover_through=None,
            recovery_changes=()):
    """Sign a specific public handoff using a verified policy snapshot on the offline host."""
    transfer.separate(directory, key_dir, output)
    key = transfer.signing_key(key_dir, KEY)
    recovery = key.public_key().public_bytes_raw().hex()
    recovering = recover_through is not None
    with transfer.locked(directory):
        packet = records.read(directory / feed.filename(channel))
        now = feed.utcnow()
        check_source(packet, channel, authority, stream, digest, now, recovering=recovering)
        prior = packet.get("handoff", {})
        former = prior.get("former", [])
        backup_recovery.check_history(recovery_changes, channel, packet, recovery, successor, now)
        require(trust.is_key(successor) and not trust.key_history(packet).intersection((successor, recovery)),
                "use separate authority and transfer keys")
        last = recover_through if recovering else packet["revision"]
        require(type(last) is int and last >= packet["revision"], "recovery revision precedes checkpoint")
        payload = dict(schema=1, channel=channel.name, stream=stream, checkpoint=digest, former=former + [authority],
                       successor=successor, recovery_key=recovery, mode="recover" if recovering else "rotate",
                       last_recovery=len(former) + 1 if recovering else prior.get("last_recovery", 0),
                       revision=last + 1, issued_at=now.isoformat())
        approval = transfer.sign(feed.APPROVAL_DOMAIN, payload, key)
        feed.check_approval(approval, channel, recovery, now)
        require(not output.exists(), "approval file already exists")
        records.save(output, approval)
        return dict(status="approved", **payload)


def install(directory, channel, key_dir, recovery, approval_file, *, recovery_changes=()):
    """Replace exactly the approved source with a policy signed by the successor."""
    transfer.separate(directory, key_dir, approval_file)
    key = transfer.signing_key(key_dir, feed.KEY)
    successor = key.public_key().public_bytes_raw().hex()
    with transfer.locked(directory):
        now = feed.utcnow()
        approval = records.read(approval_file)
        approved = feed.check_approval(approval, channel, recovery, now)
        require(successor == approval["successor"], "wrong successor private key")
        recovering = approval["mode"] == "recover"
        path = directory / feed.filename(channel)
        source = records.read(path)
        old = approval["former"][-1]
        issued = check_source(source, channel, old, approval["stream"], approval["checkpoint"], now,
                              recovering=recovering)
        prior = source.get("handoff", {})
        backup_recovery.check_history(recovery_changes, channel, source, recovery, successor, now)
        require(approval["former"] == prior.get("former", []) + [old]
                and (recovering or approval["last_recovery"] == prior.get("last_recovery", 0))
                and issued <= approved and now > issued and approval["revision"] > source["revision"]
                and (recovering or approval["revision"] == source["revision"] + 1),
                "approval does not extend the source policy")
        payload = {k: source[k] for k in feed.FIELDS}
        if recovering:
            for pin in (source["active"], source["staged"]):
                if pin:
                    payload.update(trust.change_keys(payload, "revoke", pin))
        payload.update(revision=approval["revision"], handoff=approval)
        return feed.sign_and_save(path, channel, payload, key, now)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("directory", type=Path)
    for action in ("pin", "block", "approve", "install"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        cmd.add_argument("channel", choices=trust.CHANNELS)
        cmd.add_argument("directory", type=Path, help="endpoint trust directory or private policy directory")
        if action != "install":
            cmd.add_argument("--authority-key", required=True, help="current authority public pin")
        if action in ("pin", "install"):
            cmd.add_argument("--recovery-key", required=True, help="independently verified offline public pin")
        if action in ("approve", "install"):
            cmd.add_argument("--key-dir", type=Path, required=True,
                             help="offline recovery key" if action == "approve" else "successor authority key")
            cmd.add_argument("--approval", type=Path, required=True, help="separate private approval file")
            cmd.add_argument("--recovery-change", type=Path, action="append", default=[],
                             help="recovery changes since the last authority handoff, oldest first")
        if action == "approve":
            cmd.add_argument("--next-key", required=True)
            cmd.add_argument("--stream", required=True)
            cmd.add_argument("--digest", required=True, help="trusted policy digest from distribution output")
            cmd.add_argument("--recover-through", type=int, help="emergency only, highest observed revision")
    args = parser.parse_args()
    if args.action == "keygen":
        return transfer.keygen(args.directory, KEY)
    channel = trust.CHANNELS[args.channel]
    if args.action == "approve":
        return approve(args.directory, channel, args.key_dir, args.authority_key, args.next_key,
                       args.stream, args.digest, args.approval, recover_through=args.recover_through,
                       recovery_changes=args.recovery_change)
    if args.action == "install":
        return install(args.directory, channel, args.key_dir, args.recovery_key, args.approval,
                       recovery_changes=args.recovery_change)
    return configure(args.directory, channel, args.authority_key, recovery=getattr(args, "recovery_key", None))


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except transfer.ERRORS as error:
        print(json.dumps(dict(status="error", reason=transfer.diagnostic(error))))
        sys.exit(1)
