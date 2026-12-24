#!/usr/bin/env python3
"""Stage, promote, renew and retire signed release generations."""
import argparse
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

import backup_state
import backup_status
import backup_trust
import mirror_check
import release_monitor as monitor
import release_storage as storage
import repo
import publisher_io as durable
import publisher_feed as feeds

CHANNELS = ("development", "testing", "stable")
DEFAULT_KEEP = 3
DEFAULT_GRACE_HOURS = 24
DEFAULT_GC_MINUTES = 24 * 60
NS_PER_MINUTE = 60 * 1_000_000_000
RELEASE_ERRORS = (OSError, ValueError, repo.RepositoryError, subprocess.CalledProcessError)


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


def pinned_documents(base, tree, catalog):
    state = base / "private"
    current = catalog.get("root_version", 1)
    delegated = "delegated" in catalog
    documents = read_tree(tree, current, delegated)
    for step in range(1, current + 1):
        expected = (repo.role_directory(state, step) / "root.json").read_bytes()
        require(documents[f"{step}.root"] == expected, "release root differs from publisher")
    return documents


def verify_metadata(base, tree, catalog, minimum_hours):
    """Recheck the actual release tree and the authoritative publisher pins."""
    documents = pinned_documents(base, tree, catalog)
    targets = mirror_check.verified_targets(documents, documents["1.root"], catalog)
    exact_tree(tree / "pool", (mirror_check.archive_name(item) for item in targets.values()))
    scope = catalog.get("scope", "profile")
    policy = repo.publisher_policy(base / "private", scope)
    if policy:
        for target in targets.values():
            policy.check(target.custom)
    return report(documents, targets, catalog["version"], catalog.get("root_version", 1),
                  "delegated" in catalog, scope, minimum_hours), targets


def verify(base, tree, catalog, minimum_hours):
    info, targets = verify_metadata(base, tree, catalog, minimum_hours)
    repo.check_packages(base / "private", tree / "pool", targets, scope=info["scope"])
    return info


def active_expiry(documents, current, delegated):
    """Superseded roots do not constrain the lifetime of the active release."""
    active = [f"{current}.root", *(name for _, name, _, _ in mirror_check.index_roles(delegated))]
    return min(repo.Metadata.from_bytes(documents[name]).signed.expires for name in active)


def report(documents, targets, version, current, delegated, scope, minimum_hours):
    expires = active_expiry(documents, current, delegated)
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


def release_catalog(base, directory, generation):
    exact_tree(directory, ("catalog.json", "public"))
    snapshot = directory / "catalog.json"
    require(snapshot.is_file() and not snapshot.is_symlink(), "unsafe release catalog")
    catalog = repo.read_catalog(directory, publisher_state=base / "private")
    require(catalog["version"] == generation, "wrong staged generation")
    return catalog


def checked_release(base, directory, generation, hours):
    catalog = release_catalog(base, directory, generation)
    return verify(base, directory / "public", catalog, hours)


@contextmanager
def locked_store(base, store, action):
    require(store != base and not any(store.is_relative_to((base / name).resolve())
                                      for name in ("private", "public")), "choose a separate release store")
    state = base / "private"
    read_only = action in ("gc", "storage", "health")
    if read_only:
        require(store.is_dir() and not (store / ".lock").is_symlink() and (store / ".lock").is_file(),
                "expected an initialized release store")
    else:
        store.mkdir(parents=True, exist_ok=True)
    mode = "rb" if read_only else "a"
    with (state / "publish.lock").open("rb") as publisher, (store / ".lock").open(mode) as lock:
        # Both renewal and promotion can allocate a signed generation.
        writing = action in ("renew", "promote")
        fcntl.flock(publisher, fcntl.LOCK_EX if writing else fcntl.LOCK_SH)
        fcntl.flock(lock, fcntl.LOCK_EX)
        if durable.pending(state):
            if writing:
                durable.recover(state, base / "public", state / "catalog.json", repo.replace)
            elif action != "health":
                raise ValueError("publication pending, run repo.py recover")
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
            require(action in ("stage", "storage-config") and not any(store.glob("generation-*"))
                    and not any(store.glob(".gc-*")),
                    "release store has no publisher identity")
        yield catalog, identity


def switch_channel(link, previous, generation):
    require(previous <= generation, "channel rollback refused")
    if previous != generation:
        with tempfile.TemporaryDirectory(dir=link.parent) as tmp:
            candidate = Path(tmp) / "channel"
            candidate.symlink_to(f"generation-{generation}/public", target_is_directory=True)
            require(channel_generation(link) == previous, "channel changed during operation")
            os.replace(candidate, link)
            durable.sync(link.parent)


def check_channel(base, channel):
    """Verify the active channel from the default store for serving or provisioning."""
    require(channel in CHANNELS, "invalid release channel")
    base = base.resolve()
    store = (base / "releases").resolve()
    with locked_store(base, store, "check") as (publisher, _):
        generation = channel_generation(store / channel)
        require(generation, "promote the channel before using it")
        require(generation <= publisher.get("reserved_version", publisher["version"]),
                "channel ahead of publisher reservations")
        info = checked_release(base, store / f"generation-{generation}", generation, 0)
        require(channel_generation(store / channel) == generation, "channel changed during verification, retry")
        return info


def reissue(base, store, link, previous, publisher, source, targets, minimum_hours):
    """Re-sign exactly one verified package selection under the current role keys."""
    state = base / "private"
    version = repo.next_generation(publisher)
    current = publisher.get("root_version", 1)
    require(source.get("root_version", 1) == current, "root changed, promote an approved release")
    require(source.get("scope", "profile") == publisher.get("scope", "profile"), "channel scope changed")
    require("extras_public" not in source and "extras_public" not in publisher,
            "external extras signer required, publish a newly signed release")
    for key in source["packages"]:
        require(key in publisher["packages"] and publisher.get("withdrawn_at", {}).get(key, 0) <= source["version"],
                f"cannot renew withdrawn package {key}")
        require((key in source.get("delegated", ())) == (key in publisher.get("delegated", ())),
                f"delegation changed for {key}, promote an approved release")
    directory = store / f"generation-{version}"
    require(not directory.exists() and not directory.is_symlink(), "reserved generation already exists")
    pool = store / f'generation-{source["version"]}' / "public/pool"
    budget = storage.Budget(store, publisher)
    budget.check(item.length for item in targets.values())
    with tempfile.TemporaryDirectory(dir=store) as tmp:
        candidate = Path(tmp) / "candidate"
        tree = candidate / "public"
        metadata = tree / "metadata"
        metadata.mkdir(parents=True)
        (tree / "pool").mkdir()
        repo.check_packages(state, pool, targets, scope=source.get("scope", "profile"),
                            destination=tree / "pool")
        documents = [(f"{step}.root", (repo.role_directory(state, step) / "root.json").read_bytes())
                     for step in range(1, current)]
        keys = repo.role_directory(state, current)
        documents.extend(repo.sign_metadata(keys, version, targets, None, source.get("delegated")))
        snapshot = json.dumps(dict(source, version=version), sort_keys=True).encode()
        budget.check([len(snapshot), *(len(data) for _, data in documents)])
        for name, data in documents:
            (metadata / (name + ".json")).write_bytes(data)
        (candidate / "catalog.json").write_bytes(snapshot)
        result = checked_release(base, candidate, version, minimum_hours)
        budget.finish(candidate, result)
        # An interruption may skip a version but must never reuse one that
        # was visible, including in another store sharing this publisher.
        repo.replace(state / "catalog.json", json.dumps(dict(publisher, reserved_version=version)).encode())
        durable.tree(candidate)
        durable.move(candidate, directory)
        switch_channel(link, previous, version)
    return dict(result, channel=link.name, previous_generation=previous, source_generation=source["version"])


def promote_from(base, store, publisher, source_name, generation, link, old, minimum_hours):
    """Promote an explicitly selected active channel, never an arbitrary old snapshot."""
    require(channel_generation(store / source_name) == generation,
            "source channel changed, check the active generation")
    require(generation <= publisher.get("reserved_version", publisher["version"]),
            "source channel ahead of publisher reservations")
    directory = store / f"generation-{generation}"
    source = release_catalog(base, directory, generation)
    _, targets = verify_metadata(base, directory / "public", source, 0)
    if old:
        # A renewal can make the older package set's metadata version higher.
        # Compare signed package versions, not just generation numbers.
        previous = store / f"generation-{old}"
        active = release_catalog(base, previous, old)
        # An emergency promotion can replace a revoked previous release.
        mirror_check.verified_targets(pinned_documents(base, previous / "public", active),
                                      (base / "private/root.json").read_bytes(), active)
        for key, entry in active["packages"].items():
            candidate = source["packages"].get(key)
            if candidate is None:
                require(key in publisher.get("withdrawn", {}), f"promotion would drop {key}")
            elif candidate != entry:
                require(repo.release(candidate["info"]["custom"]) > repo.release(entry["info"]["custom"]),
                        f"promotion would downgrade or replace {key}")
    result = reissue(base, store, link, old, publisher, source, targets, minimum_hours)
    return dict(result, source_channel=source_name)


def release(base, store, action, generation=None, channel=None, minimum_hours=0, *,
            within_hours=None, from_channel=None):
    base, store = base.resolve(), store.resolve()
    require(action in ("stage", "check", "promote", "renew"), "invalid release action")
    require(action in ("stage", "renew") or (type(generation) is int and 0 < generation <= 2147483647),
            "expected a positive generation number")
    require(action not in ("promote", "renew") or channel in CHANNELS, "invalid release channel")
    require(from_channel is None or (action == "promote" and from_channel in CHANNELS and from_channel != channel),
            "choose a different source channel for promotion")
    require(0 <= minimum_hours <= 8760, "expected a validity window of 0 to 8760 hours")
    require(within_hours is None or (action == "renew" and 1 <= within_hours < 24),
            "renewal window must be between 1 and 23 hours")
    with locked_store(base, store, action) as (publisher, identity):
        repo.check_feed(base / "private", publisher)
        # A reservation belongs to the publisher, never to a package selection.
        catalog = publisher.copy()
        catalog.pop("publisher_policy", None)
        catalog.pop("publisher_feed", None)
        floor = catalog.pop("reserved_version", catalog["version"])
        if action in ("promote", "renew"):
            link = store / channel
            old = channel_generation(link)
            require(old <= floor, "channel ahead of publisher reservations")
        if from_channel is not None:
            return promote_from(base, store, publisher, from_channel, generation, link, old, minimum_hours)
        if action == "renew":
            if not old and within_hours is not None:
                return dict(channel=channel, status="unconfigured")
            require(old, "promote the channel before renewing it")
            directory = store / f"generation-{old}"
            source = release_catalog(base, directory, old)
            # An hourly freshness check needs only authenticated metadata.
            # When due, reissue verifies every package as it copies it.
            info, targets = verify_metadata(base, directory / "public", source, 0)
            if within_hours is not None:
                minimum_hours = max(minimum_hours, within_hours)
                if datetime.fromisoformat(info["expires"]) > datetime.now(timezone.utc) + timedelta(hours=minimum_hours):
                    return dict(info, channel=channel, status="fresh")
            result = reissue(base, store, link, old, publisher, source, targets, minimum_hours)
            return dict(result, status="renewed")
        pin = store / ".identity"
        if action == "stage":
            generation = catalog["version"]
        directory = store / f"generation-{generation}"
        if action == "stage" and not directory.exists() and not directory.is_symlink():
            budget = storage.Budget(store, publisher)
            snapshot = json.dumps(catalog, sort_keys=True).encode()
            if budget.cap or budget.reserve:
                docs = mirror_check.read_metadata(base / "public/metadata", catalog.get("root_version", 1),
                                                  "delegated" in catalog)
                budget.check([len(snapshot), *(len(data) for data in docs.values()),
                              *(item["info"]["length"] for item in catalog["packages"].values())])
            with tempfile.TemporaryDirectory(dir=store) as tmp:
                candidate = Path(tmp) / "candidate"
                candidate.mkdir()
                tree = candidate / "public"
                tree.mkdir()
                with redirect_stdout(sys.stderr):
                    repo.check(base, tree)
                (candidate / "catalog.json").write_bytes(snapshot)
                report = checked_release(base, candidate, generation, minimum_hours)
                budget.finish(candidate, report)
                if not pin.exists():
                    repo.replace(pin, json.dumps(identity, sort_keys=True).encode())
                durable.tree(candidate)
                durable.move(candidate, directory)
                durable.sync(store.parent)
                return report
        if action == "check":
            return checked_release(base, directory, generation, minimum_hours)
        # Refuse to promote yesterday's contents after a withdrawal or rotation.
        require(generation == catalog["version"] and release_catalog(base, directory, generation) == catalog,
                "only the current publisher generation can be promoted")
        report, targets = verify_metadata(base, directory / "public", catalog, minimum_hours)
        timestamp = (base / "public/metadata/timestamp.json").read_bytes()
        require(hashlib.sha256(timestamp).hexdigest() == report["timestamp_sha256"],
                "staged release differs from current publisher timestamp")
        if action == "promote" and old > generation:
            # Renewal may have advanced this channel past an otherwise
            # current staged release. Never move the client version backwards.
            return reissue(base, store, link, old, publisher, catalog, targets, minimum_hours)
        repo.check_packages(base / "private", directory / "public/pool", targets, scope=report["scope"])
        if action == "stage":
            return report
        switch_channel(link, old, generation)
        return dict(report, channel=channel)


def renew_due(base, store, within_hours=8):
    """Run one scheduler pass. A broken channel must not starve its peers."""
    results = {}
    try:
        feeds.manage(base, automatic=True)
    except RELEASE_ERRORS as error:
        results["publisher-feed"] = dict(status="error", error=str(error))
    for channel in CHANNELS:
        try:
            results[channel] = release(base, store, "renew", channel=channel, within_hours=within_hours)
        except RELEASE_ERRORS as error:
            results[channel] = dict(channel=channel, status="error", error=str(error))
    return results


def archived_targets(documents, catalog):
    """Authenticate historical contents only. Never use this for serving or signing."""
    earliest = min(repo.Metadata.from_bytes(data).signed.expires for data in documents.values())
    return mirror_check.verified_targets(documents, documents["1.root"], catalog,
                                         now=earliest - timedelta(microseconds=1))


def gc_inventory(base, directory, generation, scope, pending, *, full=False):
    """Validate the managed layout, allowing missing entries only after a GC rename."""
    files, directories = [], []
    device = directory.parent.stat().st_dev
    size = 0

    def children(path, allowed):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_dev == device, f"unsafe release directory {path}")
        names = {entry.name for entry in path.iterdir()}
        require(names <= allowed if pending else names == allowed, f"unexpected release contents in {path}")
        if path != directory:
            directories.append(path.relative_to(directory))
        return names

    def record(path):
        nonlocal size
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_dev == device,
                f"unsafe release file {path}")
        size += info.st_size
        if path != directory / "catalog.json":
            files.append(path.relative_to(directory))

    top = children(directory, {"catalog.json", "public"})
    expires, trash = None, directory
    if top:
        snapshot = directory / "catalog.json"
        record(snapshot)
        digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        trash = directory.parent / f".gc-{generation}-{digest}"
        require(not pending or directory == trash, "interrupted collection catalog changed")
        catalog = repo.read_catalog(directory, publisher_state=base / "private")
        require(catalog["version"] == generation and catalog.get("scope", "profile") == scope,
                f"wrong generation or scope in {directory}")
        tree = directory / "public"
        names = children(tree, {"metadata", "pool"}) if "public" in top else set()
        if "metadata" in names:
            roles = (*mirror_check.root_history(catalog.get("root_version", 1)),
                     *mirror_check.index_roles("delegated" in catalog))
            metadata = tree / "metadata"
            for name in children(metadata, {name + ".json" for _, name, _, _ in roles}):
                record(metadata / name)
        if "pool" in names:
            pool = tree / "pool"
            archives = {item["path"].removeprefix("pool/") for item in catalog["packages"].values()}
            for name in children(pool, archives):
                record(pool / name)
        if not pending:
            documents = pinned_documents(base, tree, catalog)
            targets = archived_targets(documents, catalog)
            repo.check_packages(base / "private", tree / "pool", targets, strict=full, scope=scope, historical=True)
            expires = repo.Metadata.from_bytes(documents["timestamp"]).signed.expires
    return size, expires, trash, files, directories


def remove_generation(path, trash, files, directories):
    # Renaming commits the decision. Keep the catalog as an inventory
    # until all other files and subdirectories are gone.
    if path != trash:
        durable.move(path, trash)
    for item in files:
        (trash / item).unlink()
    for item in reversed(directories):
        (trash / item).rmdir()
    (trash / "catalog.json").unlink(missing_ok=True)
    trash.rmdir()
    durable.sync(trash.parent)


def validate_retention(keep, grace_hours, pins):
    require(type(keep) is int and keep >= 0, "expected a nonnegative inactive generation count")
    require(type(grace_hours) is int and 0 <= grace_hours <= 87600, "expected 0 to 87600 grace hours")
    require(all(type(n) is int and 1 <= n <= 2147483647 for n in pins), "expected positive generation pins")


def collect(base, store, *, keep=DEFAULT_KEEP, grace_hours=DEFAULT_GRACE_HOURS, pins=(), apply=False):
    """Preview or apply retention to one locked release store."""
    require(type(apply) is bool, "expected an explicit boolean for apply")
    pins = tuple(pins)
    validate_retention(keep, grace_hours, pins)
    base, store = base.resolve(), store.resolve()
    with locked_store(base, store, "gc") as (publisher, identity):
        ceiling = publisher.get("reserved_version", publisher["version"])
        active = {name: channel_generation(store / name) for name in CHANNELS}
        releases, pending = storage.generations(store, ceiling)
        for path in store.iterdir():
            if path.name in CHANNELS:
                continue
            require(not path.is_symlink(), f"unexpected release store link {path}")

        available = releases.keys() - pending
        require(all(not n or n in available for n in active.values()), "dangling release channel")
        require(publisher["version"] not in pending, "current publisher generation pending deletion")
        require(all(n in available for n in pins), "unknown pinned generation")
        current = publisher["version"]
        inactive = available - set(active.values()) - {current}
        recent = set(sorted(inactive, reverse=True)[:keep])
        cutoff = datetime.now(timezone.utc) - timedelta(hours=grace_hours)
        retained, candidates, removals = [], [], []
        total = 0
        # Preflight the entire store before moving even one generation.
        for n, path in sorted(releases.items()):
            size, expires, trash, files, directories = gc_inventory(base, path, n, identity["scope"], n in pending)
            reasons = [name for name, version in active.items() if n == version]
            if n == current:
                reasons.append("publisher")
            if n in pins:
                reasons.append("pinned")
            if n in recent:
                reasons.append("recent")
            if expires and expires > cutoff:
                reasons.append("expiry-grace")
            if reasons:
                retained.append(dict(generation=n, reasons=reasons))
                continue
            candidates.append(n)
            total += size
            removals.append((path, trash, files, directories))

        if apply:
            for removal in removals:
                require(all(channel_generation(store / name) == active[name] for name in CHANNELS),
                        "channel changed during collection")
                remove_generation(*removal)
        return dict(dry_run=not apply, retained=retained, candidates=candidates, pending=sorted(pending),
                    bytes=total, removed=candidates if apply else [])


def storage_report(base, store, *, details=False, changes=None, reset=False):
    base, store = base.resolve(), store.resolve()
    action = "storage-config" if changes is not None else "storage"
    with locked_store(base, store, action) as (publisher, identity):
        if changes is not None:
            pin = store / ".identity"
            if not pin.exists():
                repo.replace(pin, json.dumps(identity, sort_keys=True).encode())
            storage.configure(store, changes, reset)
        policy = storage.load(store) or storage.DEFAULTS
        active = {name: channel_generation(store / name) for name in CHANNELS}
        return storage.report(store, publisher, active, policy, details=details)


def health_channels(base, store, publisher, report, now, required, warn_hours, root_warn_days, full):
    """Check each active selection independently, verifying shared generations once."""
    active, checked = {}, {}
    alerts = report["alerts"]
    for name in CHANNELS:
        try:
            n = channel_generation(store / name)
            active[name] = n
            if not n:
                report["channels"][name] = dict(status="unconfigured")
                if name in required:
                    alerts.append(monitor.alert("channel-missing", name))
                continue
            require(n <= publisher.get("reserved_version", publisher["version"]), "unreserved generation")
            if n not in checked:
                directory = store / f"generation-{n}"
                catalog = release_catalog(base, directory, n)
                require(catalog.get("scope", "profile") == report["scope"], "channel scope changed")
                info, targets = verify_metadata(base, directory / "public", catalog, 0)
                if full:
                    repo.check_packages(base / "private", directory / "public/pool", targets, scope=info["scope"])
                root = repo.role_directory(base / "private", info["root_version"]) / "root.json"
                root_expiry = repo.Metadata.from_bytes(root.read_bytes()).signed.expires
                checked[n] = dict(info, root_expires=root_expiry.isoformat())
            require(channel_generation(store / name) == n, "channel changed during verification")
            info = checked[n]
            warnings = []
            if datetime.fromisoformat(info["expires"]) <= now + timedelta(hours=warn_hours):
                warnings.append("metadata-expiring")
            if datetime.fromisoformat(info["root_expires"]) <= now + timedelta(days=root_warn_days):
                warnings.append("root-expiring")
            if info["root_version"] != publisher.get("root_version", 1):
                warnings.append("root-behind")
            alerts.extend(monitor.alert(code, name, "warning") for code in warnings)
            report["channels"][name] = dict(info, status="warning" if warnings else "ok")
        except RELEASE_ERRORS as error:
            code = "metadata-expired" if str(error).startswith("expired ") else "channel-invalid"
            if str(error).startswith("revoked package release "):
                code = "package-revoked"
            report["channels"][name] = dict(status="error", reason=code, generation=active.get(name))
            alerts.append(monitor.alert(code, name))
    if len(active) == len(CHANNELS) and not any(active.values()):
        alerts.append(monitor.alert("no-active-channels", "store"))
    return active


def health_report(base, store, *, required=(), warn_hours=8, root_warn_days=30, full=False,
                  max_worker_age=None, results=None, started=None, backup_records=None,
                  max_backup_hours=30, max_drill_hours=30, offsite_drill_status=None,
                  max_offsite_drill_hours=174, offsite_drill_key=None, max_status_minutes=60):
    """Inspect the local store without publishing. Only a monitored worker records a heartbeat."""
    base, store = base.resolve(), store.resolve()
    alerts = []
    report = dict(schema=1, event="health" if results is None else "renewal-pass",
                  channels={}, alerts=alerts, full=full)
    if results is not None:
        report["operations"] = monitor.operations(results)
        for name, item in results.items():
            if item["status"] == "error":
                alerts.append(monitor.alert("collection-failed" if name == "gc" else "renewal-failed", name))
    try:
        with locked_store(base, store, "health") as (publisher, identity):
            now = datetime.now(timezone.utc)
            if durable.pending(base / "private") or durable.pending(base / "private/ca"):
                alerts.append(monitor.alert("publication-pending", "store"))
            report.update(timestamp=now.isoformat(), scope=identity["scope"], publisher_sha256=identity["publisher"])
            if "publisher_feed" in publisher:
                try:
                    feed = feeds.current(base / "private", publisher).fresh(now)
                    feeds.signing_key(base / "private", feed)
                    path = base / "public" / feeds.NAME
                    require(not path.is_symlink() and path.read_bytes() == feed.data, "feed publication pending")
                    report["publisher_feed"] = dict(sequence=feed.sequence, expires=feed.expires.isoformat(),
                                                    sha256=feed.digest)
                    if feed.expires - now <= timedelta(hours=warn_hours):
                        alerts.append(monitor.alert("publisher-feed-expiring", "publisher", "warning"))
                except RELEASE_ERRORS:
                    alerts.append(monitor.alert("publisher-feed-invalid", "publisher"))
            pin = repo.publisher_policy(base / "private", identity["scope"])
            if pin:
                report["publisher_policy_sha256"] = pin.digest
                if any((name, entry["info"]["custom"]["version"], str(entry["info"]["custom"]["revision"]))
                       in pin.revoked for name, entry in publisher["packages"].items()):
                    alerts.append(monitor.alert("package-revoked", "publisher"))
            active = health_channels(base, store, publisher, report, now, required, warn_hours, root_warn_days, full)
            try:
                policy = storage.load(store) or storage.DEFAULTS
                usage = storage.report(store, publisher, active, policy)
                report["storage"] = usage
                for code in usage["warnings"]:
                    severity = "error" if code in ("store-limit", "free-space-reserve") else "warning"
                    alerts.append(monitor.alert(code, "storage", severity))
                if usage["pending_bytes"]:
                    alerts.append(monitor.alert("collection-pending", "gc", "warning"))
            except RELEASE_ERRORS:
                report["storage"] = dict(status="error")
                alerts.append(monitor.alert("storage-unavailable", "storage"))
            if max_worker_age is not None:
                try:
                    monitor.heartbeat(store, now, max_worker_age, report)
                except RELEASE_ERRORS:
                    alerts.append(monitor.alert("worker-record-invalid", "worker"))
            if backup_records is not None:
                try:
                    backup_state.health(backup_records, now, report, max_backup_hours, max_drill_hours)
                except RELEASE_ERRORS:
                    alerts.append(monitor.alert("backup-record-invalid", "backup"))
                if offsite_drill_key is not None:
                    try:
                        backup_status.health(backup_records, offsite_drill_status, now, report,
                                             max_offsite_drill_hours, offsite_drill_key, max_status_minutes)
                    except backup_status.ERRORS:
                        alerts.append(monitor.alert("offsite-status-invalid", "backup"))
                elif offsite_drill_status is not None:
                    try:
                        backup_trust.require_unmanaged(offsite_drill_status.parent, backup_trust.STATUS)
                        backup_state.offsite_health(backup_records, offsite_drill_status, now, report,
                                                    max_offsite_drill_hours)
                    except RELEASE_ERRORS:
                        alerts.append(monitor.alert("offsite-drill-record-invalid", "backup"))
            report["status"] = monitor.status(alerts)
            if results is not None:
                if started is not None:
                    report["duration_ms"] = (time.monotonic_ns() - started) // 1_000_000
                try:
                    report["transitions"] = monitor.record(store, report)
                except RELEASE_ERRORS:
                    alerts.append(monitor.alert("monitor-write-failed", "worker"))
    except RELEASE_ERRORS:
        report["timestamp"] = datetime.now(timezone.utc).isoformat()
        alerts.append(monitor.alert("store-unavailable", "store"))
    report["status"] = monitor.status(alerts)
    return report


def renewal_worker(args, store, policy):
    """Renew first. Only a successful collection starts the next interval."""
    next_gc = None
    while True:
        started = time.monotonic_ns()
        results = renew_due(args.base, store, args.within_hours)
        if args.gc:
            statuses = {item["status"] for item in results.values()}
            if "error" in statuses:
                results["gc"] = dict(status="skipped", reason="renewal-error")
            elif any(results[name]["status"] == "unconfigured" for name in args.require_channel or ()):
                results["gc"] = dict(status="skipped", reason="channel-missing")
            elif statuses == {"unconfigured"}:
                results["gc"] = dict(status="skipped", reason="no-active-channels")
            elif next_gc is not None and time.monotonic_ns() < next_gc:
                results["gc"] = dict(status="skipped", reason="not-due")
            else:
                try:
                    report = collect(args.base, store, apply=args.gc == "apply", **policy)
                except RELEASE_ERRORS as error:
                    results["gc"] = dict(status="error", error=str(error))
                else:
                    results["gc"] = dict(report, status="applied" if args.gc == "apply" else "preview")
                    next_gc = time.monotonic_ns() + NS_PER_MINUTE * (args.gc_every_minutes or DEFAULT_GC_MINUTES)
        # Sample after collection so the worker reports the remaining pressure.
        if args.monitor:
            health = health_report(args.base, store, required=args.require_channel or (),
                                   warn_hours=args.warn_hours or 8, root_warn_days=args.root_warn_days or 30,
                                   results=results, started=started, backup_records=args.backup_records,
                                   max_backup_hours=args.max_backup_age_hours or 30,
                                   max_drill_hours=args.max_drill_age_hours or 30,
                                   offsite_drill_status=args.offsite_drill_status,
                                   max_offsite_drill_hours=args.max_offsite_drill_age_hours or 174,
                                   offsite_drill_key=args.offsite_drill_key,
                                   max_status_minutes=args.max_status_age_minutes or 60)
            results["monitor"] = health
            if "storage" in health:
                results["storage"] = health["storage"]
            changes = health.get("transitions")
            if changes is None:
                changes = monitor.transitions([], health["alerts"])
            for change in changes:
                event = dict(change, schema=1, event="alert", timestamp=health["timestamp"], scope=health.get("scope"))
                print(json.dumps(event, sort_keys=True), file=sys.stderr, flush=True)
        elif args.report_storage or (store / storage.CONFIG).exists() or (store / storage.CONFIG).is_symlink():
            try:
                results["storage"] = storage_report(args.base, store)
            except RELEASE_ERRORS as error:
                results["storage"] = dict(status="error", error=str(error))
        print(json.dumps(results, sort_keys=True), flush=True)
        if args.every_minutes is None:
            return int(any(result["status"] in ("error", "limit") for result in results.values()))
        time.sleep(60 * args.every_minutes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=repo.HERE / "build")
    parser.add_argument("--store", type=Path, help="default BASE/releases")
    parser.add_argument("--min-hours", type=int, default=0, help="required remaining metadata lifetime")
    commands = parser.add_subparsers(dest="action", required=True)
    health = commands.add_parser("health", help="inspect promoted channels and storage without making changes")
    health.add_argument("--full", action="store_true", help="also verify archives, signatures and dependencies")
    health.add_argument("--max-worker-age-minutes", type=int, help="require a recent monitored renewal pass")
    commands.add_parser("storage", help="report release sizes, filesystem space and warnings")
    config = commands.add_parser("storage-config", allow_abbrev=False, help="save storage policy for this store")
    config.add_argument("--max-store-mib", type=int, help="cap total generation file bytes in MiB (0 disables)")
    config.add_argument("--min-free-mib", type=int, help="reserve free filesystem space in MiB (0 disables)")
    config.add_argument("--warn-free-mib", type=int, help="warn below this many MiB above the reserve (0 disables)")
    config.add_argument("--reset", action="store_true", help="remove store-specific limits and reporting")
    commands.add_parser("stage", help="validate and copy the current generation")
    for action in ("check", "promote"):
        command = commands.add_parser(action)
        command.add_argument("generation", type=int)
        if action == "promote":
            command.add_argument("channel", choices=CHANNELS)
            command.add_argument("--from-channel", choices=CHANNELS,
                                 help="require this exact active source generation and re-sign its package set")
    renew = commands.add_parser("renew", help="refresh signed metadata without changing packages")
    renew.add_argument("channel", choices=CHANNELS)
    due = commands.add_parser("renew-due", allow_abbrev=False, help="refresh near-expiry channels once or repeatedly")
    due.add_argument("--within-hours", type=int, default=8, metavar="HOURS")
    due.add_argument("--every-minutes", type=int, metavar="MINUTES",
                     help="keep running in the foreground and repeat after each pass")
    due.add_argument("--report-storage", action="store_true", help="include storage usage even without a saved policy")
    due.add_argument("--monitor", action="store_true", help="record operational events and emit alert transitions")
    for command in (health, due):
        command.add_argument("--backup-records", type=Path, help="check the separate scheduled backup records")
        command.add_argument("--max-backup-age-hours", type=int, help="maximum age of a verified backup (default 30)")
        command.add_argument("--max-drill-age-hours", type=int, help="maximum age of a successful restore drill (default 30)")
        command.add_argument("--offsite-drill-status", type=Path, help="trusted recovery host status file")
        pins = command.add_mutually_exclusive_group()
        pins.add_argument("--offsite-drill-key", help="pinned Ed25519 public key for signed status")
        pins.add_argument("--offsite-drill-trust-dir", dest="offsite_drill_key", type=Path,
                          help="local status verification policy directory")
        command.add_argument("--max-status-age-minutes", type=int, help="maximum signed transfer age (default 60)")
        command.add_argument("--max-offsite-drill-age-hours", type=int, help="maximum off-site drill age (default 174)")
        command.add_argument("--require-channel", action="append", choices=CHANNELS,
                             help="treat an absent channel as an error, repeatable")
        command.add_argument("--warn-hours", type=int, help="warn before active metadata expires (default 8)")
        command.add_argument("--root-warn-days", type=int, help="warn before root expiry (default 30)")
    due.add_argument("--gc", choices=("preview", "apply"), help="opt in to collection after successful renewal checks")
    due.add_argument("--gc-every-minutes", type=int, metavar="MINUTES",
                     help=f"minimum interval between successful foreground collections (default {DEFAULT_GC_MINUTES})")
    gc = commands.add_parser("gc", help="preview collection of expired, inactive release generations")
    for command in (gc, due):
        command.add_argument("--keep", type=int, help=f"retain newest inactive releases (default {DEFAULT_KEEP})")
        command.add_argument("--grace-hours", type=int,
                             help=f"wait after signed timestamp expiry (default {DEFAULT_GRACE_HOURS})")
        command.add_argument("--pin", type=int, action="append", help="protect a generation, repeatable")
    gc.add_argument("--apply", action="store_true", help="remove eligible generations and finish interrupted removals")
    args = parser.parse_args()
    store = args.store or args.base / "releases"
    if args.action in ("health", "renew-due"):
        if args.offsite_drill_status is not None and args.backup_records is None:
            parser.error("--offsite-drill-status requires --backup-records")
        if args.offsite_drill_key is not None and (
                not backup_trust.valid_pin(args.offsite_drill_key) or args.offsite_drill_status is None):
            parser.error("use --offsite-drill-status and a status key or trust directory")
        if args.max_status_age_minutes is not None and (
                args.offsite_drill_key is None or not 1 <= args.max_status_age_minutes <= 10080):
            parser.error("use --offsite-drill-key or --offsite-drill-trust-dir and 1..10080 minutes for signed status age")
        if args.max_offsite_drill_age_hours is not None and (
                args.offsite_drill_status is None or not 1 <= args.max_offsite_drill_age_hours <= 87600):
            parser.error("use --offsite-drill-status and 1..87600 hours for the off-site drill age")
        for limit in (args.max_backup_age_hours, args.max_drill_age_hours):
            if limit is not None and (args.backup_records is None or not 1 <= limit <= 87600):
                parser.error("backup age limits require --backup-records and 1..87600 hours")
        if args.warn_hours is not None and not 1 <= args.warn_hours <= 8760:
            parser.error("use --warn-hours 1..8760")
        if args.root_warn_days is not None and not 1 <= args.root_warn_days <= 3650:
            parser.error("use --root-warn-days 1..3650")
        if args.action == "health":
            if args.min_hours or (args.max_worker_age_minutes is not None and not 1 <= args.max_worker_age_minutes <= 525600):
                parser.error("use --warn-hours for health and --max-worker-age-minutes 1..525600")
            result = health_report(args.base, store, full=args.full, required=args.require_channel or (),
                                   warn_hours=args.warn_hours or 8, root_warn_days=args.root_warn_days or 30,
                                   max_worker_age=args.max_worker_age_minutes, backup_records=args.backup_records,
                                   max_backup_hours=args.max_backup_age_hours or 30,
                                   max_drill_hours=args.max_drill_age_hours or 30,
                                   offsite_drill_status=args.offsite_drill_status,
                                   max_offsite_drill_hours=args.max_offsite_drill_age_hours or 174,
                                   offsite_drill_key=args.offsite_drill_key,
                                   max_status_minutes=args.max_status_age_minutes or 60)
            print(json.dumps(result, sort_keys=True))
            return int(result["status"] == "error")
        if not args.monitor and (args.require_channel or args.warn_hours or args.root_warn_days or args.backup_records):
            parser.error("health options on renew-due require --monitor")
    if args.action in ("storage", "storage-config"):
        if args.min_hours:
            parser.error("storage commands do not use --min-hours")
        changes = None
        if args.action == "storage-config":
            changes = {key: vars(args)[key] for key in storage.DEFAULTS if vars(args)[key] is not None}
            if bool(changes) == args.reset or any(n < 0 for n in changes.values()):
                parser.error("choose nonnegative MiB settings or --reset")
        result = storage_report(args.base, store, details=True, changes=changes, reset=getattr(args, "reset", False))
        print(json.dumps(result, sort_keys=True))
        return int(args.action == "storage" and result["status"] == "limit")
    if args.action in ("gc", "renew-due"):
        policy = dict(keep=DEFAULT_KEEP if args.keep is None else args.keep,
                      grace_hours=DEFAULT_GRACE_HOURS if args.grace_hours is None else args.grace_hours,
                      pins=args.pin or ())
        try:
            validate_retention(**policy)
        except ValueError as error:
            parser.error(str(error))
    if args.action == "gc":
        if args.min_hours:
            parser.error("use --grace-hours for gc")
        result = collect(args.base, store, **policy, apply=args.apply)
        print(json.dumps(result, sort_keys=True))
        return
    if args.action == "renew-due":
        if args.min_hours or not 1 <= args.within_hours <= 23:
            parser.error("use --within-hours 1..23 for renew-due")
        if args.every_minutes is not None and not 1 <= args.every_minutes < 60 * args.within_hours:
            parser.error("the interval must be positive and shorter than the renewal window")
        if not args.gc and any(v is not None for v in (args.keep, args.grace_hours, args.pin, args.gc_every_minutes)):
            parser.error("collection options require --gc preview or --gc apply")
        if args.gc_every_minutes is not None:
            if args.every_minutes is None or args.gc_every_minutes < args.every_minutes:
                parser.error("--gc-every-minutes requires --every-minutes and must be at least that interval")
        return renewal_worker(args, store, policy)
    result = release(args.base, store, args.action,
                     getattr(args, "generation", None), getattr(args, "channel", None), args.min_hours,
                     from_channel=getattr(args, "from_channel", None))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except RELEASE_ERRORS as error:
        sys.exit(f"release: {error}")
