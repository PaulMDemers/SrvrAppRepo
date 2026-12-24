#!/usr/bin/env python3
"""Fetch selected system packages into an offline SrvrOS image store."""

import argparse
import fcntl
import hashlib
import http.client
import ssl
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlsplit

from tuf.api.exceptions import DownloadError, DownloadHTTPError, RepositoryError
from tuf.ngclient.fetcher import FetcherInterface
from tuf.api.metadata import Metadata
from tuf.ngclient import Updater

from cryptography.hazmat.primitives import serialization

import mirror_check
import repo
import publisher_feed as feeds


def source(url):
    parts = urlsplit(url)
    loopback = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if (not parts.hostname or parts.username is not None or parts.password is not None or
            parts.path not in ("", "/") or parts.query or parts.fragment or
            not (parts.scheme == "https" or (loopback and parts.scheme == "http")) or parts.port == 0):
        raise ValueError("expected an HTTPS origin or a loopback HTTP development mirror")
    return url.removesuffix("/")


class MirrorFetcher(FetcherInterface):
    """Use one configured origin with system trust or an explicit private CA."""

    def __init__(self, origin, ca):
        self.origin = origin
        self.host = urlsplit(origin)
        if ca and self.host.scheme != "https":
            raise ValueError("a CA file requires HTTPS")
        self.context = ssl.create_default_context(cafile=ca) if self.host.scheme == "https" else None

    def _fetch(self, url):
        if not url.startswith(self.origin + "/"):
            raise DownloadError("unexpected system repository origin")
        if self.context:
            conn = http.client.HTTPSConnection(self.host.netloc, context=self.context, timeout=20)
        else:
            conn = http.client.HTTPConnection(self.host.netloc, timeout=20)
        try:
            conn.request("GET", urlsplit(url).path)
            with conn.getresponse() as response:
                if response.status != 200:
                    raise DownloadHTTPError(f"{url}: HTTP {response.status}", response.status)
                while chunk := response.read(65536):
                    yield chunk
        except (OSError, http.client.HTTPException) as exc:
            raise DownloadError(f"Cannot read {url}: {exc}") from exc
        finally:
            conn.close()


def install(url, root, key, store, ids, ca=None):
    origin = source(url)
    fetcher = MirrorFetcher(origin, ca)
    if not ids or len(ids) > 16 or len(set(ids)) != len(ids):
        raise ValueError("select one to sixteen distinct package IDs")
    # Keep the metadata cache separate from the image selector. Serialize
    # refresh and download, then let SrvrOS recheck the complete transaction.
    # The verifier runs with the OS checkout as its working directory.
    store = store.absolute()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    if store.is_symlink():
        raise ValueError("expected an image package directory")
    cache = store / "repository"
    cache.mkdir(mode=0o700, exist_ok=True)
    if cache.is_symlink():
        raise ValueError("expected a repository cache directory")
    bootstrap = root.read_bytes()
    if not 0 < len(bootstrap) <= 4096:
        raise ValueError("invalid system bootstrap root")
    if key.stat().st_size > repo.FEED_LIMIT:
        raise ValueError("oversized system publisher pin")
    publisher = owner = key.read_bytes()
    feed = repo.Feed(publisher, "system", verify=feeds.verify) if publisher.startswith(repo.FEED) else None
    history = ""
    if feed or publisher.startswith(repo.PREFIX):
        pin = feed.policy if feed else repo.Policy(publisher, "system")
        history = pin.data.decode("ascii")
        owner = repo.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin.owner)).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    policy = {"origin": origin, "root": hashlib.sha256(bootstrap).hexdigest(),
              "publisher": hashlib.sha256(owner).hexdigest()}
    with (cache / "lock").open("a") as lock, tempfile.TemporaryDirectory(dir=cache) as temp:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active = cache / "verified"
        metadata = active
        previous = ""
        if active.exists() or active.is_symlink():
            if active.is_symlink():
                raise ValueError("linked system metadata cache")
            saved = json.loads((active / "source.json").read_bytes())
            previous = saved.pop("publisher_policy", "")
            prior = saved.pop("publisher_feed", None)
            if saved != policy or (prior is not None and not feed):
                raise ValueError("system repository source differs from the pinned source")
            if prior is not None:
                old = repo.Feed(prior.encode("ascii"), "system", pin.owner, feeds.verify)
                if old.policy.data.decode() != previous:
                    raise ValueError("inconsistent cached publisher feed")
                if old.sequence >= feed.sequence:
                    feed = old.follows(feed)
                else:
                    # A newer, explicitly supplied pin may recover the authority.
                    feed.follows(old, repin=True).fresh()
        else:
            metadata = Path(temp) / "initial"
            metadata.mkdir()
        if feed:
            if feed.origin != origin:
                raise ValueError("publisher feed origin mismatch")
            data = fetcher.download_bytes(origin + "/" + feeds.NAME, repo.FEED_LIMIT)
            feed = repo.Feed(data, "system", pin.owner, feeds.verify).follows(feed).fresh()
            publisher = feed.data
            history = feed.policy.data.decode()
            policy["publisher_feed"] = publisher.decode()
        if not history.startswith(previous):
            raise ValueError("system repository source differs from the pinned source")
        if history:
            policy["publisher_policy"] = history
        # Serialize the trust decision with offline image assembly. Release
        # the store before the installer acquires it in its own process.
        fd = os.open(store, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if metadata != active or history != previous or feed:
                repo.replace(metadata / "source.json", json.dumps(policy).encode())
            # An emergency decision survives later metadata failures.
            if feed and metadata != active:
                repo.durable.move(metadata, active)
        finally:
            os.close(fd)
        if feed:
            metadata = active
        key = Path(temp) / "publisher.pub"
        key.write_bytes(publisher)
        client = Updater(str(metadata), origin + "/metadata/", target_base_url=origin + "/",
                         bootstrap=bootstrap, fetcher=fetcher)
        client.refresh()
        targets = Metadata.from_file(str(metadata / "targets.json")).signed.targets
        if not 1 <= len(targets) <= 128:
            raise ValueError("invalid system catalog size")
        indexed = {}
        for path in targets:
            target = client.get_targetinfo(path)
            if not target or not isinstance(target.custom, dict) or target.custom.get("scope") != "system":
                raise ValueError("expected a system-only mirror")
            mirror_check.archive_name(target)
            package = target.custom.get("id")
            if not isinstance(package, str) or not package or package in indexed:
                raise ValueError("invalid or duplicate system package ID")
            indexed[package] = target
        queue, selected, total = list(ids), {}, 0
        while queue:
            name = queue.pop(0)
            if name in selected:
                continue
            if name not in indexed:
                raise ValueError(f"{name} is unavailable in the system catalog")
            if len(selected) >= 16:
                raise ValueError("system installation exceeds 16 downloads")
            target = indexed[name]
            archive = Path(temp) / mirror_check.archive_name(target)
            client.download_target(target, str(archive))
            repo.package_tool("verify", archive, "--system-key", key.resolve())
            manifest = json.loads(repo.package_tool("inspect", archive))["manifest"]
            if manifest["scope"] != "system" or target.custom != {
                    k: manifest[k] for k in ("id", "name", "scope", "version", "revision")}:
                raise ValueError(f"system target identity mismatch for {name}")
            total += manifest["payload"]["unpacked_size"]
            if total > 256 << 20:
                raise ValueError("system installation exceeds 256 MiB")
            selected[name] = archive
            queue.extend(pin["id"] for pin in manifest["requires"])
        # A failed initial download cannot strand the store on a bad pin.
        if metadata != active:
            metadata.rename(active)
        return repo.system_tool(store, key, "install", *selected.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("--ca", type=Path, help="use this private CA bundle for HTTPS")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--system-key", type=Path, required=True)
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("ids", nargs="+")
    args = parser.parse_args()
    print(install(args.origin, args.root, args.system_key, args.store, args.ids, args.ca), end="")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RepositoryError, DownloadError, subprocess.CalledProcessError) as exc:
        sys.exit(f"system-install: {exc}")
