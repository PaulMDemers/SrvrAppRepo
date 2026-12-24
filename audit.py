#!/usr/bin/env python3
"""Audit a local or HTTPS SrvrAppRepo release with independently provisioned public pins."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from tuf.api.exceptions import DownloadError, DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata, Root

import mirror_check
import release
from release import require
import repo
from system_install import MirrorFetcher


def public_pin(path, tree, limit=4096):
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit,
            f"missing, linked or oversized public pin {path}")
    if tree is not None:
        require(not path.resolve().is_relative_to(tree.resolve()), "use independent public pins outside the release")
    return path.read_bytes()


def publisher_pem(data):
    """Accept the native hex pin or the image builder's public PEM."""
    if re.fullmatch(b"[0-9a-f]{64}\n?", data):
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data.decode("ascii")))
    else:
        key = serialization.load_pem_public_key(data)
        require(isinstance(key, Ed25519PublicKey), "expected an Ed25519 publisher key")
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def local_tree(path):
    channel = None
    tree = path
    if path.is_symlink():
        require(path.name in release.CHANNELS, "unmanaged release channel")
        channel = release.channel_generation(path)
        parent = path.parent / f"generation-{channel}"
        require(not parent.is_symlink(), "linked release generation")
        tree = parent / "public"
    require(not tree.is_symlink() and tree.is_dir(), "missing or linked release directory")
    metadata = tree / "metadata"
    require(not metadata.is_symlink() and metadata.is_dir(), "missing or linked metadata directory")
    current = sum(p.name.endswith(".root.json") for p in metadata.iterdir())
    delegated = (metadata / "extras.json").is_file()
    return tree, channel, release.read_tree(tree, current, delegated), current, delegated


def remote_metadata(fetcher):
    """Only fixed, bounded names are requested before signature verification."""
    def get(name, limit, optional=False):
        try:
            return fetcher.download_bytes(f"{fetcher.origin}/metadata/{name}.json", limit)
        except DownloadHTTPError as exc:
            if optional and exc.status_code == 404:
                return None
            raise

    documents = {}
    for version in range(1, 67):
        name = f"{version}.root"
        data = get(name, 4096, optional=version > 1)
        if data is None:
            break
        require(version <= 65, "unsupported root history")
        documents[name] = data
    current = len(documents)
    for _, name, _, limit in mirror_check.index_roles(True):
        data = get(name, limit, optional=name == "extras")
        if data is not None:
            documents[name] = data
    return documents, current, "extras" in documents


def audit(path, root, publisher, *, scope="profile", minimum_generation=1, minimum_hours=0, ca=None):
    require(scope in ("profile", "system"), "expected profile or system scope")
    require(type(minimum_generation) is int and 1 <= minimum_generation <= 2147483647,
            "expected a positive minimum generation")
    require(type(minimum_hours) is int and 0 <= minimum_hours <= 8760,
            "expected a validity window of 0 to 8760 hours")
    fetcher = tree = channel = None
    if "://" in str(path):
        origin = str(path).removesuffix("/")
        repo.validate_https_origin(origin)
        fetcher = MirrorFetcher(origin, ca)
    else:
        require(ca is None, "--ca requires an HTTPS origin")
        path = Path(path)
        tree, channel, documents, current, delegated = local_tree(path)

    pinned = public_pin(root, tree)
    authority = Metadata.from_bytes(pinned).signed
    require(isinstance(authority, Root), "expected a public TUF root")
    pub = public_pin(publisher, tree, repo.FEED_LIMIT)
    if pub.startswith(repo.FEED):
        feed = repo.Feed(pub, scope)
        if fetcher:
            require(origin == feed.origin, "publisher feed origin mismatch")
            data = fetcher.download_bytes(origin + "/publisher.feed", repo.FEED_LIMIT)
            feed = repo.Feed(data, scope, feed.policy.owner).follows(feed)
        pem = feed.fresh().data
    elif pub.startswith(repo.PREFIX):
        pem = repo.Policy(pub, scope).data
    else:
        pem = publisher_pem(pub)
    if fetcher:
        documents, current, delegated = remote_metadata(fetcher)
    require(not delegated or scope == "profile", "system releases cannot delegate targets")
    roles, targets = mirror_check.verified_index(documents, pinned, current, delegated,
                                                  pin_version=authority.version)
    generation = roles["timestamp"].version
    require(type(generation) is int and minimum_generation <= generation <= 2147483647,
            f"generation {generation} outside required range starting at {minimum_generation}")
    require(channel is None or generation == channel, "channel generation differs from signed metadata")
    names = [mirror_check.archive_name(target) for target in targets.values()]
    for target in targets.values():
        require(isinstance(target.custom, dict) and target.custom.get("scope", "profile") == scope,
                "package scope differs from requested scope")

    with tempfile.TemporaryDirectory() as work:
        state = Path(work)
        (state / "publisher.pub").write_bytes(pem)
        try:
            if fetcher:
                # Reject an insufficient deployment window before any archive GET.
                release.report(documents, targets, generation, current, delegated, scope, minimum_hours)

                def download(name, length):
                    return fetcher.download_bytes(f"{origin}/pool/{name}", length)

                repo.check_archives(state, targets, download, scope=scope)
                timestamp = fetcher.download_bytes(origin + "/metadata/timestamp.json", 2048)
                require(timestamp == documents["timestamp"], "release changed during audit, retry")
            else:
                release.exact_tree(tree / "pool", names)
                repo.check_packages(state, tree / "pool", targets, scope=scope)
        except subprocess.CalledProcessError as exc:
            raise ValueError("package verification failed, check the publisher pin and scope") from exc
    result = release.report(documents, targets, generation, current, delegated, scope, minimum_hours)
    if pub.startswith(repo.FEED):
        result.update(publisher_feed_sha256=feed.digest, publisher_sequence=feed.sequence)
    result.update(ok=True, delegated=delegated, pinned_root_version=authority.version,
                  pinned_root_sha256=hashlib.sha256(pinned).hexdigest(),
                  active_root_sha256=hashlib.sha256(documents[f"{current}.root"]).hexdigest(),
                  publisher_sha256=hashlib.sha256(pub).hexdigest())
    if channel is not None:
        require(release.channel_generation(path) == channel, "release changed during audit, retry")
        result["channel"] = path.name
    if fetcher:
        result["origin"] = origin
    return result


def run(args):
    options = dict(scope=args.scope, minimum_generation=args.min_generation,
                   minimum_hours=args.min_hours, ca=args.ca)
    if "://" not in args.path:
        require(args.timeout is None, "--timeout requires an HTTPS origin")
        return audit(args.path, args.root, args.publisher, **options)

    # Bound the entire CLI run, including a peer that keeps a socket alive
    # by slowly trickling data. MirrorFetcher also sets a 20s socket timeout.
    seconds = 300 if args.timeout is None else args.timeout
    require(1 <= seconds <= 3600, "expected an HTTPS audit timeout of 1 to 3600 seconds")

    def expired(*_):
        raise TimeoutError("HTTPS audit deadline exceeded")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        return audit(args.path, args.root, args.publisher, **options)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="local channel, exact public release directory or HTTPS origin")
    parser.add_argument("--ca", type=Path, help="trusted private CA bundle for HTTPS")
    parser.add_argument("--timeout", type=int, help="overall HTTPS audit timeout in seconds (default 300)")
    parser.add_argument("--root", type=Path, required=True, help="trusted public TUF root JSON")
    parser.add_argument("--publisher", type=Path, required=True, help="trusted publisher PEM or hex pin")
    parser.add_argument("--scope", choices=("profile", "system"), default="profile")
    parser.add_argument("--min-generation", type=int, default=1)
    parser.add_argument("--min-hours", type=int, default=0, help="minimum remaining metadata lifetime")
    parser.add_argument("--json", action="store_true", help="print one JSON result on stdout")
    args = parser.parse_args()
    try:
        result = run(args)
    except (OSError, ValueError, UnsupportedAlgorithm, RepositoryError, DownloadError) as error:
        if args.json:
            print(json.dumps(dict(ok=False, error=str(error)), sort_keys=True))
        else:
            print(f"audit failed: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("OK {scope} generation {generation}, root {root_version}, {packages} package(s), "
              "earliest expiry {expires}".format(**result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
