#!/usr/bin/env python3
"""Change the trusted package pin independently of TUF role rotation."""
import argparse
import fcntl
import json
from pathlib import Path
import sys
import tempfile

import repo
import release as channels
import publisher_io as durable
import publisher_feed as feeds


def retained_archives(base, catalog, keep):
    """The exclusive publisher lock also excludes channel switches."""
    paths = {base / "public" / item["path"]: item["info"]["hashes"]["sha256"]
             for item in catalog["packages"].values()}
    store = base / "releases"
    for name in channels.CHANNELS:
        generation = channels.channel_generation(store / name)
        if not generation:
            continue
        directory = store / f"generation-{generation}"
        snapshot = channels.release_catalog(base, directory, generation)
        tree = directory / "public"
        docs = channels.pinned_documents(base, tree, snapshot)
        for target in channels.archived_targets(docs, snapshot).values():
            paths[tree / "pool" / repo.mirror_check.archive_name(target)] = target.hashes["sha256"]
    for path in keep:
        paths.setdefault(path, None)
    return paths


def change(base, action, *, release=None, keep=()):
    state = base / "private"
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if durable.pending(state):
            raise ValueError("run repo.py recover before changing publisher policy")
        catalog = repo.read_catalog(state)
        scope = catalog.get("scope", "profile")
        owner = repo.read_public_key(state / "publisher.pub").public_bytes_raw().hex()
        policy = repo.publisher_policy(state, scope) or repo.Policy(
            f"srvpkg-policy-v1 {scope} {owner}\n".encode(), scope)
        if action == "export":
            return policy
        data = policy.data
        if action == "revoke":
            package, version, revision = release
            if any(len(str(field).split()) != 1 or str(field).strip() != str(field)
                   for field in release):
                raise ValueError("invalid package release")
            if (package, version, str(revision)) in policy.revoked:
                if "publisher_feed" in catalog:
                    feeds.expose(base, feeds.current(state, catalog))
                return policy
            data += f"revoke {package} {version} {revision}\n".encode("ascii")
        elif action == "rotate":
            paths = retained_archives(base, catalog, keep)
            accepted = set()
            with tempfile.TemporaryDirectory(dir=state) as tmp:
                copy = Path(tmp) / "input.srvpkg"
                for path, expected in paths.items():
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > 36 << 20:
                        raise ValueError("invalid archive to retain")
                    raw = path.read_bytes()
                    digest = durable.digest(raw)
                    if expected and digest != expected:
                        raise ValueError("publisher archive mismatch")
                    copy.write_bytes(raw)
                    # A previously revoked archive may still be installed. Keep
                    # its exact signer for repair without lifting its revocation.
                    repo.verified_manifest(state, copy, scope, retain=True)
                    if digest not in policy.kept:
                        accepted.add(digest)
                key = repo.generate_key(Path(tmp), "next")
                raw = key.public_key().public_bytes_raw().hex()
                data += b"".join(f"keep {digest}\n".encode() for digest in sorted(accepted))
                data += f"rotate {raw}\n".encode()
                repo.Policy(data, scope, owner)
                durable.move(Path(tmp) / "next.pem", state / f"publisher-{raw}.pem")
        else:
            raise ValueError("invalid publisher operation")
        result = repo.Policy(data, scope, owner)
        if "publisher_feed" in catalog:
            return feeds.issue(base, catalog, result).policy
        catalog["publisher_policy"] = data.decode("ascii")
        repo.replace(state / "catalog.json", json.dumps(catalog).encode())
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    rotate = commands.add_parser("rotate", help="switch package signers and retain current archives")
    rotate.add_argument("--keep", type=Path, action="append", default=[],
                        help="also retain this verified archive, repeatable")
    revoke = commands.add_parser("revoke", help="ban one release across signing keys")
    revoke.add_argument("id")
    revoke.add_argument("version")
    revoke.add_argument("revision")
    commands.add_parser("export", help="write a new public pin file").add_argument("output", type=Path)
    commands.add_parser("feed-init", help="enable signed policy distribution").add_argument("origin")
    commands.add_parser("feed-renew", help="renew the signed policy")
    recovery = commands.add_parser("feed-recover", help="replace the authority using a trusted checkpoint")
    recovery.add_argument("checkpoint", type=Path)
    recovery.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action.startswith("feed-"):
            feed = feeds.manage(args.base.resolve(), origin=getattr(args, "origin", None),
                                checkpoint=getattr(args, "checkpoint", None), expected=getattr(args, "sha256", None))
            print(json.dumps(dict(path=str(args.base / "public" / feeds.NAME), sha256=feed.digest,
                                  authority=feed.authority, sequence=feed.sequence, expires=feed.expires.isoformat())))
            return
        release = (args.id, args.version, args.revision) if args.action == "revoke" else None
        policy = change(args.base.resolve(), args.action, release=release,
                        keep=getattr(args, "keep", ()))
        if args.action == "export":
            with args.output.open("xb") as output:
                output.write(policy.data)
        print("SHA256", policy.digest)
        print("Active key", policy.active)
    except channels.RELEASE_ERRORS as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
