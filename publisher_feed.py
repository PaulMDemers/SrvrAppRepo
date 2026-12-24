"""Signed, expiring policy distribution, independent of the TUF generation."""
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import publisher_io as durable
import repo
from srvpkg_policy import DOMAIN, FEED, FEED_LIMIT, Feed, Policy, STAMP

NAME = "publisher.feed"


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def verify(key, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
    except InvalidSignature as error:
        raise ValueError("invalid publisher feed signature") from error


def current(state, catalog):
    if "publisher_feed" not in catalog:
        return None
    raw = catalog["publisher_feed"]
    if not isinstance(raw, str):
        raise ValueError("invalid publisher feed record")
    owner = repo.read_public_key(state / "publisher.pub").public_bytes_raw().hex()
    feed = Feed(raw.encode("ascii"), catalog.get("scope", "profile"), owner, verify)
    if feed.policy.data.decode() != catalog.get("publisher_policy"):
        raise ValueError("publisher policy differs from reserved feed")
    return feed


def signing_key(state, feed):
    path = state / f"feed-{feed.authority}.pem"
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("unsafe publisher feed key")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if key.public_key().public_bytes_raw().hex() != feed.authority:
        raise ValueError("publisher feed signing key mismatch")
    return key


def check_public(base, feed):
    """Do not overwrite a newer public checkpoint after a partial restore."""
    path = base / "public" / NAME
    if path.is_symlink():
        raise ValueError("linked publisher feed")
    if not path.exists():
        return False
    if not feed or not path.is_file() or path.stat().st_size > FEED_LIMIT:
        raise ValueError("unexpected public publisher feed")
    data = path.read_bytes()
    if data == feed.data:
        return True
    prior = Feed(data, feed.scope, feed.policy.owner, verify)
    feed.follows(prior, repin=True)
    return False


def expose(base, feed):
    path = base / "public" / NAME
    if not check_public(base, feed):
        path.parent.mkdir(exist_ok=True)
        durable.sync(base)
        durable.replace(path, feed.data)


def issue(base, catalog, policy, *, origin=None, recover=None):
    """Caller holds publish.lock. Reserve the exact signature before serving."""
    state = base / "private"
    old = current(state, catalog)
    if recover:
        if old:
            recover.follows(old, repin=True)
        if not recover.policy.data.startswith(policy.data):
            raise ValueError("recovery would discard publisher policy")
        policy = recover.policy
        old = recover
    if origin:
        repo.validate_https_origin(origin)
        if old:
            raise ValueError("publisher feed already initialized")
    elif not old:
        raise ValueError("initialize publisher feed first")
    check_public(base, old)
    issued = now()
    if old and issued < old.issued:
        raise ValueError("publisher clock moved backwards")
    if origin or recover:
        with tempfile.TemporaryDirectory(dir=state) as tmp:
            key = repo.generate_key(Path(tmp), "signer")
            raw = key.public_key().public_bytes_raw().hex()
            durable.move(Path(tmp) / "signer.pem", state / f"feed-{raw}.pem")
    else:
        key = signing_key(state, old)
        raw = old.authority
    seq = old.sequence + 1 if old else 1
    expires = issued + timedelta(days=2)
    header = f"{DOMAIN} {raw} {seq} {issued:{STAMP}} {expires:{STAMP}} {origin or old.origin}\n"
    message = header.encode("ascii") + policy.data
    data = FEED + key.sign(message).hex().encode() + b"\n" + message
    catalog.update(publisher_feed=data.decode(), publisher_policy=policy.data.decode())
    result = current(state, catalog)
    if old and not recover:
        result.follows(old)
    durable.replace(state / "catalog.json", json.dumps(catalog).encode())
    expose(base, result)
    return result


def manage(base, *, origin=None, checkpoint=None, expected=None, automatic=False):
    state = base / "private"
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog = repo.read_catalog(state)
        if automatic and "publisher_feed" not in catalog:
            return None
        if durable.pending(state):
            raise ValueError("recover pending publication before updating publisher feed")
        feed = current(state, catalog)
        if automatic and feed and feed.expires - now() > timedelta(hours=24):
            feed.fresh(now())
            expose(base, feed)
            return feed
        scope = catalog.get("scope", "profile")
        owner = repo.read_public_key(state / "publisher.pub").public_bytes_raw().hex()
        policy = repo.publisher_policy(state, scope) or Policy(f"srvpkg-policy-v1 {scope} {owner}\n".encode(), scope)
        recover = None
        if checkpoint:
            if checkpoint.is_symlink() or not checkpoint.is_file() or checkpoint.stat().st_size > FEED_LIMIT:
                raise ValueError("invalid recovery checkpoint")
            recover = Feed(checkpoint.read_bytes(), scope, owner, verify)
            if expected != recover.digest:
                raise ValueError("trusted feed checkpoint digest mismatch")
            active = recover.policy.active
            role = "publisher" if active == owner else f"publisher-{active}"
            if repo.role_signer(state, role).public_key.keyval["public"] != active:
                raise ValueError("restore the matching package signer first")
        return issue(base, catalog, policy, origin=origin, recover=recover)


def continuity(base, catalog=None, *, check_keys=False):
    """Allow the backup ledger to check ancestry without exporting private state."""
    state = base / "private"
    catalog = catalog if catalog is not None else repo.read_catalog(state)
    feed = current(state, catalog)
    public = base / "public" / NAME
    if public.is_symlink() or (feed and (not public.is_file() or public.read_bytes() != feed.data)) or (
            not feed and public.exists()):
        raise ValueError("inconsistent public publisher feed, run repo.py recover")
    if feed and check_keys:
        signing_key(state, feed)
    if "publisher_policy" not in catalog:
        return None
    policy = feed.policy if feed else repo.publisher_policy(state, catalog.get("scope", "profile"))
    prefixes = []
    digest = hashlib.sha256()
    for line in policy.data.splitlines(keepends=True):
        digest.update(line)
        # A keep group is committed by its terminating rotate record.
        if not line.startswith(b"keep "):
            prefixes.append(digest.hexdigest())
    return dict(history=prefixes, sequence=feed.sequence if feed else 0,
                digest=feed.digest if feed else None)
