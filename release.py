#!/usr/bin/env python3
"""Validate and promote one static mirror generation at a time on a local filesystem."""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import mirror_check
import repo

CHANNELS = ("development", "testing", "stable")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_tree(directory, names):
    require(not directory.is_symlink() and directory.is_dir(), f"unsafe directory {directory}")
    require({p.name for p in directory.iterdir()} == set(names), f"unexpected release contents in {directory}")


def read_tree(tree, current, delegated):
    exact_tree(tree, ("metadata", "pool"))
    metadata = tree / "metadata"
    roles = (*mirror_check.root_history(current), *mirror_check.index_roles(delegated))
    exact_tree(metadata, (name + ".json" for _, name, _, _ in roles))
    return mirror_check.read_metadata(metadata, current, delegated)


def verify(base, tree, catalog, minimum_hours):
    """Recheck the actual release tree and the authoritative publisher pins."""
    state = base / "private"
    version = catalog["version"]
    current = catalog.get("root_version", 1)
    delegated = "delegated" in catalog
    documents = read_tree(tree, current, delegated)
    for step in range(1, current + 1):
        expected = (repo.role_directory(state, step) / "root.json").read_bytes()
        require(documents[f"{step}.root"] == expected, "release root differs from publisher")
    targets = mirror_check.verified_targets(documents, (state / "root.json").read_bytes(), catalog)
    exact_tree(tree / "pool", (mirror_check.archive_name(item) for item in targets.values()))
    scope = catalog.get("scope", "profile")
    repo.check_packages(state, tree / "pool", targets, scope=scope)
    return report(documents, targets, version, current, delegated, scope, minimum_hours)


def report(documents, targets, version, current, delegated, scope, minimum_hours):
    # Only the current root needs to remain fresh during the requested window.
    active = [f"{current}.root", *(name for _, name, _, _ in mirror_check.index_roles(delegated))]
    expires = min(repo.Metadata.from_bytes(documents[name]).signed.expires for name in active)
    require(expires > datetime.now(timezone.utc) + timedelta(hours=minimum_hours),
            "release expires inside the requested deployment window")
    return dict(generation=version, scope=scope, packages=len(targets), root_version=current,
                expires=expires.isoformat(), root_sha256=hashlib.sha256(documents["1.root"]).hexdigest(),
                timestamp_sha256=hashlib.sha256(documents["timestamp"]).hexdigest())


def channel_generation(link):
    if not link.is_symlink():
        require(not link.exists(), f"refusing to replace unmanaged path {link}")
        return 0
    match = re.fullmatch(r"generation-([1-9][0-9]*)/public", os.readlink(link))
    require(match, f"unmanaged channel link {link}")
    return int(match[1])


def checked_release(base, directory, generation, hours):
    exact_tree(directory, ("catalog.json", "public"))
    snapshot = directory / "catalog.json"
    require(snapshot.is_file() and not snapshot.is_symlink(), "unsafe release catalog")
    catalog = repo.read_catalog(directory, publisher_state=base / "private")
    require(catalog["version"] == generation, "wrong staged generation")
    return verify(base, directory / "public", catalog, hours)


def release(base, store, action, generation=None, channel=None, minimum_hours=0):
    base, store = base.resolve(), store.resolve()
    require(action in ("stage", "check", "promote"), "invalid release action")
    require(action == "stage" or (type(generation) is int and 0 < generation <= 2147483647),
            "expected a positive generation number")
    require(action != "promote" or channel in CHANNELS, "invalid release channel")
    require(0 <= minimum_hours <= 8760, "expected a validity window of 0 to 8760 hours")
    require(store != base and not any(store.is_relative_to((base / name).resolve())
                                      for name in ("private", "public")), "choose a separate release store")
    state = base / "private"
    store.mkdir(parents=True, exist_ok=True)
    with (state / "publish.lock").open("rb") as publisher, (store / ".lock").open("a") as lock:
        fcntl.flock(publisher, fcntl.LOCK_SH)
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog = repo.read_catalog(state)
        # A store belongs to one mirror, including across top-level key rotations.
        identity = dict(root=hashlib.sha256((state / "root.json").read_bytes()).hexdigest(),
                        publisher=hashlib.sha256((state / "publisher.pub").read_bytes()).hexdigest(),
                        scope=catalog.get("scope", "profile"))
        pin = store / ".identity"
        if pin.exists() or pin.is_symlink():
            require(pin.is_file() and not pin.is_symlink() and json.loads(pin.read_bytes()) == identity,
                    "release store belongs to a different mirror")
        else:
            require(action == "stage" and not any(store.glob("generation-*")),
                    "release store has no publisher identity")
        if action == "stage":
            generation = catalog["version"]
        directory = store / f"generation-{generation}"
        if action == "stage" and not directory.exists() and not directory.is_symlink():
            with tempfile.TemporaryDirectory(dir=store) as tmp:
                candidate = Path(tmp) / "candidate"
                candidate.mkdir()
                tree = candidate / "public"
                tree.mkdir()
                with redirect_stdout(sys.stderr):
                    repo.check(base, tree)
                (candidate / "catalog.json").write_text(json.dumps(catalog, sort_keys=True))
                report = checked_release(base, candidate, generation, minimum_hours)
                if not pin.exists():
                    repo.replace(pin, json.dumps(identity, sort_keys=True).encode())
                candidate.rename(directory)
                return report
        report = checked_release(base, directory, generation, minimum_hours)
        if action == "check":
            return report
        # Refuse to promote yesterday's contents after a withdrawal or rotation.
        require(generation == catalog["version"] and repo.read_catalog(directory, publisher_state=base / "private") == catalog,
                "only the current publisher generation can be promoted")
        timestamp = (base / "public/metadata/timestamp.json").read_bytes()
        require(hashlib.sha256(timestamp).hexdigest() == report["timestamp_sha256"],
                "staged release differs from current publisher timestamp")
        if action == "promote":
            link = store / channel
            old = channel_generation(link)
            require(old <= generation, "channel rollback refused")
            if old != generation:
                with tempfile.TemporaryDirectory(dir=store) as tmp:
                    candidate = Path(tmp) / "channel"
                    candidate.symlink_to(f"{directory.name}/public", target_is_directory=True)
                    os.replace(candidate, link)
            report["channel"] = channel
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=repo.HERE / "build")
    parser.add_argument("--store", type=Path, help="default BASE/releases")
    parser.add_argument("--min-hours", type=int, default=0, help="required remaining metadata lifetime")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("stage", help="validate and copy the current generation")
    for action in ("check", "promote"):
        command = commands.add_parser(action)
        command.add_argument("generation", type=int)
        if action == "promote":
            command.add_argument("channel", choices=CHANNELS)
    args = parser.parse_args()
    result = release(args.base, args.store or args.base / "releases", args.action,
                     getattr(args, "generation", None), getattr(args, "channel", None), args.min_hours)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"release: {error}")
