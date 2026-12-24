#!/usr/bin/env python3
"""Create, verify and rehearse offline recovery of one SrvrAppRepo publisher."""
import argparse
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

import backup_state as records
import mirror_check
import mirror_keys
import publisher_feed as feeds
import release
import release_storage
import repo
from release import require


def directories(base, extra=()):
    """Map additional stores to portable names. Always include the default if present."""
    stores = {}
    if (base / "releases").exists() or (base / "releases").is_symlink():
        stores["releases"] = base / "releases"
    parent = base / "stores"
    require(not parent.is_symlink(), "linked stores directory")
    named = [(p.name, p) for p in parent.iterdir()] if parent.exists() else []
    for option in extra:
        name, sep, value = option.partition("=")
        require(sep and value, "expected --store NAME=PATH")
        named.append((name, Path(value).absolute()))
    for name, path in named:
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name), "invalid store name")
        key = "stores/" + name
        require(key not in stores and path.resolve() not in [p.resolve() for p in stores.values()],
                "duplicate store")
        stores[key] = path
    return stores


def inventory(base, destination=None, *, extra=(), capture=False):
    """Hash names, types, link targets and file bytes in a deterministic order."""
    stores = directories(base, extra)
    roots = {"private": base / "private", "public": base / "public", **stores}
    if not capture:
        expected = {name.split("/")[0] for name in roots}
        require({p.name for p in base.iterdir()} == expected, "unexpected publisher backup contents")
    omitted = {"private/tls", "private/ca", "public/trust", *(s + "/.monitor" for s in stores)}
    digest = hashlib.sha256(b"SrvrAppRepo publisher backup v1\n")
    count = total = 0

    def visit(path, name, depth=0):
        nonlocal count, total
        if capture and name in omitted:
            return
        info = path.lstat()
        target = destination / name if destination else None
        if stat.S_ISDIR(info.st_mode):
            require(depth <= 6, "unexpected backup directory depth")
            row = [name, "directory"]
            if target:
                target.mkdir(mode=0o700)
        elif stat.S_ISREG(info.st_mode):
            require(info.st_nlink == 1, f"hard-linked backup file {name}")
            with path.open("rb") as source:
                if target:
                    file_hash = hashlib.sha256()
                    with target.open("xb") as output:
                        os.fchmod(output.fileno(), 0o600)
                        while block := source.read(1024 * 1024):
                            file_hash.update(block)
                            output.write(block)
                else:
                    file_hash = hashlib.file_digest(source, "sha256")
            count += 1
            total += info.st_size
            row = [name, "file", info.st_size, file_hash.hexdigest()]
        else:
            parent, _, leaf = name.rpartition("/")
            require(stat.S_ISLNK(info.st_mode) and parent in stores and leaf in release.CHANNELS,
                    f"unsupported backup entry {name}")
            generation = release.channel_generation(path)
            link = f"generation-{generation}/public"
            require(generation and os.readlink(path) == link, "invalid channel link")
            if target:
                target.symlink_to(link, target_is_directory=True)
            row = [name, "link", link]
        digest.update(json.dumps(row, separators=(",", ":")).encode() + b"\n")
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):
                visit(child, name + "/" + child.name, depth + 1)

    if destination and any(name.startswith("stores/") for name in roots):
        (destination / "stores").mkdir(mode=0o700)
    for name, path in sorted(roots.items()):
        require(not path.is_symlink() and path.is_dir(), f"missing or linked directory {name}")
        if name in stores:
            pin = path / ".identity"
            require(not pin.is_symlink() and pin.is_file(), f"uninitialized store {name}")
        visit(path, name)
    return dict(sha256=digest.hexdigest(), files=count, bytes=total)


def check_keys(state, catalog, documents):
    """Match public identities using existing key readers. Never issue new signatures."""
    public = repo.read_public_key(state / "publisher.pub").public_bytes_raw().hex()
    policy = repo.publisher_policy(state, catalog.get("scope", "profile"))
    require(public == (state / "publisher.hex").read_text().strip() and
            (policy.active if policy else public) == repo.role_signer(
                state, repo.signing_key(state).stem).public_key.keyval["public"], "publisher key mismatch")
    current = catalog.get("root_version", 1)
    keys = repo.role_directory(state, current)
    root = repo.Metadata.from_bytes(documents[f"{current}.root"]).signed
    roles = mirror_keys.ONLINE if "offline_root" in catalog else mirror_keys.ROLES
    for role in roles:
        require(root.roles[role].keyids == [repo.role_signer(keys, role).public_key.keyid],
                f"active {role} key mismatch")
    if "delegated" in catalog and "extras_public" not in catalog:
        authority = repo.Metadata.from_bytes(documents["targets"]).signed.delegations
        require(authority.roles["extras"].keyids == [repo.role_signer(keys, "extras").public_key.keyid],
                "extras key mismatch")


def inspect_publisher(base, minimum_generation):
    state = base / "private"
    require((state / "publish.lock").is_file(), "missing publisher lock")
    catalog = repo.read_catalog(state)
    ceiling = catalog.get("reserved_version", catalog["version"])
    require(ceiling >= minimum_generation, "backup predates the required generation")
    current = catalog.get("root_version", 1)
    scope = catalog.get("scope", "profile")
    metadata = base / "public/metadata"
    documents = mirror_check.read_metadata(metadata, current, "delegated" in catalog)
    release.exact_tree(metadata, {name + ".json" for name in documents})
    for step in range(1, current + 1):
        require(documents[f"{step}.root"] == (repo.role_directory(state, step) / "root.json").read_bytes(),
                "working root history differs from publisher")
    targets = release.archived_targets(documents, catalog)
    check_keys(state, catalog, documents)
    pool = base / "public/pool"
    policy = repo.publisher_policy(state, scope)
    trust = feeds.continuity(base, catalog, check_keys=True)
    feed = feeds.current(state, catalog)
    # Capture the emergency decision even if deployment of the fix is pending.
    repo.check_packages(state, pool, targets, scope=scope, historical=True)
    # Withdrawn and superseded archives may still be needed for recovery.
    listed = {mirror_check.archive_name(target) for target in targets.values()}
    for archive in pool.iterdir():
        if archive.name in listed:
            continue
        require(re.fullmatch(r"[0-9a-f]{64}\.srvpkg", archive.name), "unexpected working archive")
        with archive.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == archive.stem, "working archive mismatch")

    deadlines = {"working": release.active_expiry(documents, current, "delegated" in catalog)}
    if feed:
        deadlines["publisher.feed"] = feed.expires
    stores = {}
    for name, store in directories(base).items():
        with release.locked_store(base, store, "health"):
            release_storage.load(store)
            paths, pending = release_storage.generations(store, ceiling)
            active = {channel: release.channel_generation(store / channel) for channel in release.CHANNELS}
            active = {channel: n for channel, n in active.items() if n}
            require(set(active.values()) <= paths.keys() - pending, "dangling channel in backup")
            require(catalog["version"] not in pending, "publisher generation pending deletion")
            timestamps = {}
            for n, path in paths.items():
                release.gc_inventory(base, path, n, scope, n in pending, full=True)
                if n in active.values():
                    staged = release.release_catalog(base, path, n)
                    require(staged.get("root_version", 1) <= current, "channel ahead of publisher root")
                    docs = release.pinned_documents(base, path / "public", staged)
                    root = staged.get("root_version", 1)
                    expiry = release.active_expiry(docs, root, "delegated" in staged)
                    for channel, version in active.items():
                        if version == n:
                            deadlines[f"{name}/{channel}"] = expiry
                            timestamps[channel] = hashlib.sha256(docs["timestamp"]).hexdigest()
            stores[name] = dict(channels=active, timestamp_sha256=timestamps,
                                generations=len(paths) - len(pending), pending=sorted(pending))
    now = datetime.now(timezone.utc)
    return dict(scope=scope, generation=catalog["version"], reserved_generation=ceiling, root_version=current,
                bootstrap_root_sha256=hashlib.sha256(documents["1.root"]).hexdigest(),
                working_timestamp_sha256=hashlib.sha256(documents["timestamp"]).hexdigest(),
                root_sha256=hashlib.sha256(documents[f"{current}.root"]).hexdigest(),
                publisher_sha256=hashlib.sha256((state / "publisher.pub").read_bytes()).hexdigest(),
                publisher_trust=trust, publisher_feed_sha256=feed.digest if feed else None,
                publisher_policy_sha256=policy.digest if policy else None,
                offline_root="offline_root" in catalog, external_extras="extras_public" in catalog,
                stores=stores, expires={name: time.isoformat() for name, time in deadlines.items()},
                expired=sorted(name for name, expiry in deadlines.items() if expiry <= now))


def verify_tree(base, expected, minimum_generation, require_fresh, channel_floors=(), policy_sha256=None,
                feed_sha256=None, expected_trust=None):
    require(not base.is_symlink() and base.is_dir() and not base.stat().st_mode & 0o077,
            "expected a private publisher backup directory")
    report = inventory(base)
    require(report["sha256"] == expected, "backup fingerprint differs from trusted record")
    report.update(inspect_publisher(base, minimum_generation))
    if expected_trust is not None:
        require(report["publisher_trust"] == expected_trust, "replica publisher trust differs from receipt")
    if feed_sha256 is not None:
        require(report["publisher_feed_sha256"] == feed_sha256, "publisher feed differs from trusted record")
    if policy_sha256 is not None:
        require(report["publisher_policy_sha256"] == policy_sha256, "publisher policy differs from trusted record")
    for option in channel_floors:
        name, sep, value = option.partition("=")
        store, _, channel = name.rpartition("/")
        require(sep and channel in release.CHANNELS and re.fullmatch(r"[1-9][0-9]*", value),
                "expected --min-channel STORE/CHANNEL=GENERATION")
        active = report["stores"].get(store, {}).get("channels", {})
        require(active.get(channel, 0) >= int(value), f"missing or stale channel {name}")
    require(not require_fresh or not report["expired"], "working or active release metadata expired")
    return report


@contextmanager
def new_destination(source, destination, extra=()):
    """Claim an empty destination, never replace a publisher, expose only a verified copy."""
    require(not destination.is_symlink(), "refusing a linked destination")
    destination = destination.resolve()
    for path in [source, *directories(source, extra).values()]:
        require(not destination.is_relative_to(path.resolve()), "choose a destination outside the source")
    destination.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(dir=destination) as tmp:
            candidate = Path(tmp) / "publisher"
            candidate.mkdir(mode=0o700)
            yield candidate
            candidate.rename(destination / "publisher")
    except BaseException:
        destination.rmdir()
        raise


def create(source, destination, *, extra=(), minimum_generation=1, previous=None):
    source = source.resolve()
    state = source / "private"
    require(not state.is_symlink() and not (state / "publish.lock").is_symlink(), "linked publisher state")
    # Every store operation holds this publisher lock, including monitoring and GC.
    with new_destination(source, destination, extra) as candidate:
        with (state / "publish.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            require(not repo.durable.pending(state) and not repo.durable.pending(state / "ca"),
                    "publication pending, run repo.py recover")
            captured = inventory(source, candidate, extra=extra, capture=True)
        report = verify_tree(candidate, captured["sha256"], minimum_generation, False)
        if previous:
            records.check_publisher_history(previous, report)
        return report


def recover(backup, expected, *, destination=None, scratch=None, minimum_generation=1, require_fresh=False,
            channel_floors=(), policy_sha256=None, feed_sha256=None, expected_trust=None):
    require(re.fullmatch(r"[0-9a-f]{64}", expected), "expected a trusted SHA256 fingerprint")
    require(1 <= minimum_generation <= 2147483647, "invalid generation floor")
    source = backup.resolve() / "publisher"
    if destination is None and scratch is None:
        return verify_tree(source, expected, minimum_generation, require_fresh, channel_floors,
                           policy_sha256, feed_sha256, expected_trust)
    require(destination is None or scratch is None, "choose a restore or a drill")
    require(not source.is_symlink() and source.is_dir() and not source.stat().st_mode & 0o077,
            "expected a private publisher backup directory")
    require(inventory(source)["sha256"] == expected, "backup fingerprint differs from trusted record")
    if scratch is not None:
        require(not scratch.resolve().is_relative_to(backup.resolve()), "choose scratch space outside the backup")
    workspace = tempfile.TemporaryDirectory(dir=scratch) if scratch is not None else nullcontext()
    with workspace as tmp:
        target = Path(tmp) / "drill" if tmp is not None else destination
        with new_destination(backup.resolve(), target) as candidate:
            inventory(source, candidate)
            return verify_tree(candidate, expected, minimum_generation, require_fresh, channel_floors,
                               policy_sha256, feed_sha256, expected_trust)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    capture = commands.add_parser("create")
    capture.add_argument("source", type=Path)
    capture.add_argument("destination", type=Path)
    capture.add_argument("--store", action="append", default=[], metavar="NAME=PATH")
    for action in ("verify", "drill", "restore"):
        command = commands.add_parser(action)
        command.add_argument("backup", type=Path)
        command.add_argument("--sha256", required=True, help="trusted fingerprint recorded at creation")
        command.add_argument("--feed-sha256", help="independently recorded signed publisher feed digest")
        command.add_argument("--policy-sha256", help="independently recorded current publisher policy digest")
        command.add_argument("--min-generation", type=int, default=1, help="minimum publisher reservation")
        command.add_argument("--min-channel", action="append", default=[], metavar="STORE/CHANNEL=GENERATION",
                             help="require a promoted channel at or above its recorded floor, repeatable")
        command.add_argument("--require-fresh", action="store_true")
        if action == "restore":
            command.add_argument("destination", type=Path)
        if action == "drill":
            command.add_argument("--scratch", type=Path, required=True, help="parent for a disposable private copy")
    args = parser.parse_args()
    if args.action == "create":
        result = create(args.source, args.destination, extra=args.store)
    else:
        result = recover(args.backup, args.sha256, destination=getattr(args, "destination", None),
                         scratch=getattr(args, "scratch", None), minimum_generation=args.min_generation,
                         require_fresh=args.require_fresh, channel_floors=args.min_channel,
                         policy_sha256=args.policy_sha256, feed_sha256=args.feed_sha256)
    print(json.dumps(dict(result, action=args.action, ok=True, checked_at=datetime.now(timezone.utc).isoformat()),
                     sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (*release.RELEASE_ERRORS, TypeError, KeyError) as error:
        print(json.dumps(dict(ok=False, error=str(error)), sort_keys=True))
        sys.exit(1)
