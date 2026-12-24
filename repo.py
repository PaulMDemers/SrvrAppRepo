#!/usr/bin/env python3
"""Build a local, static SrvrOS profile or system package repository."""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import ipaddress
import os
import re
import ssl
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import publisher_io as durable
from publisher_io import replace
import mirror_check
import mirror_tls

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import DelegatedRole, Delegations, Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.exceptions import RepositoryError

import mirror_keys
from mirror_keys import ROLES, SERIALIZER, generate_key, role_directory, role_signer

HERE = Path(__file__).resolve().parent
OS = Path(os.environ.get("SRVROS", HERE.parent / "SrvrOS")).resolve()


sys.path.insert(0, str(OS / "tools"))
from srvpkg_policy import Policy, PREFIX, Feed, FEED, FEED_LIMIT
sys.path.pop(0)


def publisher_policy(state, scope):
    if not (state / "catalog.json").exists():
        return None
    catalog = read_catalog(state)
    if "publisher_feed" in catalog:
        import publisher_feed
        pin = publisher_feed.current(state, catalog)
        if scope != catalog.get("scope", "profile"):
            raise ValueError("publisher feed scope mismatch")
        return pin.policy
    if "publisher_policy" not in catalog:
        return None
    value = catalog["publisher_policy"]
    if not isinstance(value, str):
        raise ValueError("malformed publisher policy")
    owner = read_public_key(state / "publisher.pub").public_bytes_raw().hex()
    return Policy(value.encode("ascii"), scope, owner)


def check_feed(state, catalog):
    if "publisher_feed" in catalog:
        import publisher_feed
        feed = publisher_feed.current(state, catalog).fresh()
        if not publisher_feed.check_public(state.parent, feed):
            raise ValueError("publisher feed publication pending, run repo.py recover")
    elif (state.parent / "public/publisher.feed").exists():
        raise ValueError("publisher feed missing from catalog")


def signing_key(state):
    scope = read_catalog(state).get("scope", "profile")
    policy = publisher_policy(state, scope)
    if policy and policy.active != policy.owner:
        return state / f"publisher-{policy.active}.pem"
    return state / "publisher.pem"


def recover(base):
    results = {}
    for name, state, public, record in (
        ("packages", base / "private", base / "public", "catalog.json"),
        ("ca", base / "private/ca", base / "public/trust", "generation"),
    ):
        if state.is_dir():
            with (state / "publish.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                results[name] = durable.recover(state, public, state / record, replace)
                if name == "packages":
                    import publisher_feed
                    feed = publisher_feed.current(state, read_catalog(state))
                    if feed:
                        publisher_feed.expose(base, feed)
                        results["publisher_feed"] = feed.sequence
    return results


def signed(role, state, name=None):
    signer = role_signer(state, name or role.type)
    metadata = Metadata(role)
    metadata.sign(signer)
    return metadata.to_bytes(SERIALIZER)


def initialize_keys(state, roles, version=1, previous=None, offline=False):
    state.mkdir(mode=0o700, parents=True)
    root = Root(version=version, consistent_snapshot=False, expires=datetime.now(timezone.utc) + timedelta(days=365))
    for name in roles:
        if offline and name == "root":
            continue
        key = generate_key(state, name)
        if name == "publisher":
            (state / "publisher.hex").write_text(key.public_key().public_bytes_raw().hex() + "\n")
            (state / "publisher.pub").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        else:
            root.add_key(CryptoSigner(key).public_key, name)
    if offline:
        return
    metadata = Metadata(root)
    metadata.sign(role_signer(state, "root"))
    if previous is not None:
        metadata.sign(role_signer(previous, "root"), append=True)
    (state / "root.json").write_bytes(metadata.to_bytes(SERIALIZER))


def initialize(base, system=False, offline=False):
    state = base / "private"
    initialize_keys(state, (*ROLES, "publisher"), offline=offline)
    catalog = {"version": 0, "packages": {}}
    if system:
        catalog["scope"] = "system"
    if offline:
        catalog["offline_root"] = None
    (state / "catalog.json").write_text(json.dumps(catalog))
    durable.tree(state)
    durable.sync(base)
    if offline:
        request_root(base)
    for filename in ("root.json", "publisher.pub" if system else "publisher.hex"):
        if not offline or filename != "root.json":
            print(filename, "SHA256", hashlib.sha256((state / filename).read_bytes()).hexdigest())


def request_root(base):
    state = base / "private"
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog = read_catalog(state)
        if catalog["version"]:
            version = catalog.get("root_version", 1) + 1
        elif "offline_root" in catalog:
            version = 1
        else:
            raise ValueError("publish a generation before migrating an existing publisher")
        return mirror_keys.prepare_root(state, version)


def accept_initial_root(base, path, expected):
    state = base / "private"
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog = read_catalog(state)
        if catalog["version"] or "offline_root" not in catalog:
            raise ValueError("accept-root requires an unpublished offline-root mirror")
        mirror_keys.accept_root(state, 1, path, expected)
        catalog["offline_root"] = expected
        replace(state / "catalog.json", json.dumps(catalog).encode())


def system_tool(store, key, *args):
    return subprocess.check_output([sys.executable, OS / "tools/srvpkg_system.py", "--store", store,
                                    "--system-key", key, *args], text=True)


def package_tool(*args):
    return subprocess.check_output([sys.executable, OS / "tools/srvpkg.py", *args], cwd=OS)


def build_app(base, name, revision, *, hello_revision=None, hello_before=None, standalone=False, executable=None):
    assets = HERE / "packages" / name
    recipe = json.loads((assets / "recipe.json").read_bytes())
    recipe["revision"] = revision
    system = read_catalog(base / "private").get("scope") == "system"
    if system:
        if name != "hello":
            raise ValueError("this app requires a profile mirror")
        recipe.update(scope="system", id="example.system-hello", name="System Hello",
                      applications=[{"id": "example.system-hello", "path": "apps/SystemHello.app"}])
    if standalone:
        if name != "postcard" or hello_revision is not None:
            raise ValueError("standalone Postcard cannot pin Hello")
        recipe["requires"] = []
    if hello_revision is not None:
        if name != "postcard" or not 1 <= hello_revision <= 2147483647:
            raise ValueError("expected a positive Hello revision for Postcard")
        recipe["requires"][0]["revision"] = hello_revision
    if hello_before is not None:
        if standalone or name != "postcard" or not (hello_revision or 1) < hello_before <= 2147483647:
            raise ValueError("expected an exclusive upper Hello revision above the lower bound")
        recipe["requires"][0].update(before_version="1.0.0", before_revision=hello_before)
    if name == "hello":
        assets = OS / "examples/hello-bundle"
        executable = executable or OS / "build/examples/hello-bundle/hello.elf"
    else:
        executable = executable or OS / "build/srvrapprepo" / f"{name}.elf"
    out = base / f"{name}-{recipe['version']}-{revision}.srvpkg"
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        work = Path(tmp)
        payload = work / "payload"
        contents = payload / recipe["applications"][0]["path"] / "Contents"
        binary = contents / "bin" / name
        binary.parent.mkdir(parents=True)
        shutil.copyfile(executable, binary)
        binary.chmod(0o755)
        subprocess.run([sys.executable, OS / "tools/pack_runtime_elf.py", binary.parent], check=True)
        if name == "hello" or standalone:
            (contents / "resources").mkdir()
            greeting = contents / "resources/greeting.txt"
            if standalone:
                greeting.write_text("Greetings from Postcard!\n")
            else:
                shutil.copyfile(assets / "greeting.txt", greeting)
        if system:
            info = json.loads((assets / "manifest.json").read_bytes())
            info.update(id=recipe["id"], name=recipe["name"])
            (contents / "manifest.json").write_text(json.dumps(info))
            (payload / "share/system-hello").mkdir(parents=True)
            (payload / "share/system-hello/version").write_text(f"System Hello revision {revision}\n")
        else:
            shutil.copyfile(assets / "manifest.json", contents / "manifest.json")
        source = work / "recipe.json"
        source.write_text(json.dumps(recipe))
        package_tool("pack", source, payload, "-o", out, "--sign-key", signing_key(base / "private"))
    print(out)
    return out


def hello(base, revision):
    return build_app(base, "hello", revision)


def release(item):
    return (*map(int, item["version"].split(".")), item["revision"])


def verified_manifest(state, staged, scope="profile", historical=False, *, retain=False):
    key = "--system-key" if scope == "system" else "--trusted-key"
    policy = publisher_policy(state, scope)
    if policy:
        with tempfile.TemporaryDirectory() as work:
            pin = Path(work) / "publisher.pin"
            if retain:
                raw = policy.kept.get(durable.digest(staged.read_bytes()), policy.active)
                pin.write_bytes(Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw)).public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                package_tool("verify", staged, key, pin)
            elif historical:
                # Inventory only. Check against previously authorized signing keys
                # without making a retained generation eligible for deployment.
                keys = []
                for raw in sorted(policy.keys):
                    path = Path(work) / raw
                    path.write_bytes(Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw)).public_bytes(
                        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                    keys.extend((key, path))
                package_tool("verify", staged, *keys)
            else:
                pin.write_bytes(policy.data)
                package_tool("verify", staged, key, pin)
    else:
        package_tool("verify", staged, key, state / "publisher.pub")
    manifest = json.loads(package_tool("inspect", staged))["manifest"]
    if manifest["scope"] != scope or any(f.get("size", 0) > 16 << 20 for f in manifest["files"]):
        raise ValueError(f"unsupported {scope} payload")
    return manifest


def import_package(state, pool, filename, scope="profile"):
    # Verify the same private copy we hash, inspect, and publish.
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        staged = Path(tmp) / "input.srvpkg"
        if not filename.is_file() or filename.stat().st_size > 36 << 20:
            raise ValueError(f"expected a {scope} package of at most 36 MiB")
        shutil.copyfile(filename, staged)
        manifest = verified_manifest(state, staged, scope)
        data = staged.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        path = pool / (digest + ".srvpkg")
        if path.exists():
            if path.read_bytes() != data:
                raise ValueError("immutable archive mismatch")
        else:
            staged.rename(path)
    target = TargetFile.from_data("pool/" + path.name, data, ["sha256"])
    target.unrecognized_fields["custom"] = {k: manifest[k] for k in ("id", "name", "version", "revision")}
    if scope == "system":
        target.custom["scope"] = "system"
    return target


def read_public_key(path):
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("expected an Ed25519 public key")
    return key


def extras_init(base, publisher):
    """Provision a separate signer with the package publisher's public key."""
    trusted = publisher.read_bytes()
    if trusted.startswith(FEED):
        Feed(trusted, "profile").fresh()
    elif trusted.startswith(PREFIX):
        Policy(trusted, "profile")
    else:
        read_public_key(publisher)
    state = base / "private"
    state.mkdir(mode=0o700, parents=True)
    key = generate_key(state, "extras")
    (state / "publisher.pub").write_bytes(trusted)
    public = base / "extras.pub"
    with public.open("xb") as stream:
        stream.write(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(public, "SHA256", hashlib.sha256(public.read_bytes()).hexdigest())


def sign_extras(base, version, archives):
    """Approve exact signed packages, without loading any mirror signing key."""
    if not 1 <= version <= 2147483647 or len(archives) > 128:
        raise ValueError("invalid extras version or package count")
    state = base / "private"
    if (state / "root.json").exists():
        raise ValueError("use a dedicated extras signer directory")
    targets = {}
    seen = set()
    with tempfile.TemporaryDirectory(dir=state) as work:
        for path in archives:
            item = import_package(state, Path(work), path)
            name = item.custom["id"]
            if name in seen:
                raise ValueError(f"duplicate delegated package {name}")
            seen.add(name)
            targets[item.path] = item
    expiry = datetime.now(timezone.utc) + timedelta(days=30)
    data = signed(Targets(version, expires=expiry, targets=targets), state, "extras")
    if len(data) > 65536:
        raise ValueError("delegated catalog exceeds 64 KiB")
    output = base / f"extras-{version}.json"
    with output.open("xb") as stream:
        stream.write(data)
    print(f"Signed {len(targets)} package(s) in {output}")
    return output


def sign_metadata(state, version, targets, now, delegated=None, external=None):
    now = now or datetime.now(timezone.utc)
    root = (state / "root.json").read_bytes()
    pinned = Metadata.from_bytes(root).signed
    if pinned.is_expired(now):
        raise ValueError("development root expired")
    expiry = now + timedelta(days=30)
    indexes = {}
    delegations = None
    if delegated is not None:
        key = external[0] if external else role_signer(state, "extras").public_key
        child = {path: item for path, item in targets.items() if item.custom["id"] in delegated}
        targets = {path: item for path, item in targets.items() if path not in child}
        role = DelegatedRole("extras", [key.keyid], 1, True, paths=sorted(child))
        delegations = Delegations({key.keyid: key}, {"extras": role})
        indexes["extras"] = external[1] if external else signed(
            Targets(version, expires=expiry, targets=child), state, "extras")
    indexes["targets"] = signed(Targets(version, expires=expiry, targets=targets, delegations=delegations), state)
    if any(len(data) > 65536 for data in indexes.values()):
        raise ValueError("catalog exceeds the native 64 KiB limit per index")
    links = {name + ".json": MetaFile.from_data(version, data, ["sha256"]) for name, data in indexes.items()}
    snapshot = signed(Snapshot(version, expires=now + timedelta(days=7), meta=links), state)
    timestamp = signed(Timestamp(version, expires=now + timedelta(days=1),
                                 snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"])), state)
    return ((f"{pinned.version}.root", root), *indexes.items(), ("snapshot", snapshot), ("timestamp", timestamp))


def ca_publish(base, bundle, now=None):
    """Publish a complete replacement using keys independent of the app repository."""
    state = base / "private/ca"
    public = base / "public/trust"
    if not 0 < bundle.stat().st_size <= 512 * 1024:
        raise ValueError("expected a CA bundle up to 512 KiB")
    data = bundle.read_bytes()
    pem = rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n"
    if len(data) > 512 * 1024 or not re.fullmatch(b"(?:" + pem + b")+", data):
        raise ValueError("expected only PEM certificates with LF endings")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=data.decode("ascii"))
    stats = ctx.cert_store_stats()
    if stats["x509_ca"] != stats["x509"] or stats["x509"] != data.count(b"-----BEGIN CERTIFICATE-----"):
        raise ValueError("expected distinct CA certificates only")
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        generation = state / "generation"
        durable.recover(state, public, generation, replace)
        version = int(generation.read_text()) + 1 if generation.exists() else 1
        digest = hashlib.sha256(data).hexdigest()
        path = f"pool/{digest}.pem"
        target = TargetFile.from_data(path, data, ["sha256"])
        documents = sign_metadata(state, version, {path: target}, now)
        (public / "pool").mkdir(parents=True, exist_ok=True)
        (public / "metadata").mkdir(exist_ok=True)
        archive = public / path
        if archive.exists():
            target.verify_length_and_hashes(archive.read_bytes())
        else:
            replace(archive, data)
        for directory in (public / "pool", public, public.parent, base):
            durable.sync(directory)
        durable.commit(state, public, generation, str(version).encode(), documents, replace)
        print(f"Published CA generation {version} with {stats['x509']} roots, SHA256 {digest}")


def validate_https_origin(origin):
    match = re.fullmatch(r"https://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?", origin)
    if not match or not 1 <= int(match[2] or "443") <= 65535:
        raise ValueError("expected an HTTPS origin without a path")
    if not re.search("[A-Za-z]", match[1]):
        ipaddress.IPv4Address(match[1])
    elif not all(0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
                 for label in match[1].split(".")):
        raise ValueError("expected an ASCII DNS name")


def system_config(base, origin, channel=None):
    """Pin an independently verified system mirror generation in an OS image."""
    validate_https_origin(origin)
    state = base / "private"
    with (state / "publish.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        catalog = read_catalog(state)
        if catalog.get("scope") != "system" or not catalog["version"]:
            raise ValueError("publish a system mirror before creating the system policy")
        if "publisher_feed" in catalog:
            import publisher_feed
            if publisher_feed.current(state, catalog).origin != origin:
                raise ValueError("system publisher feed origin mismatch")
        generation = catalog["version"]
        if channel is None:
            check(base)
        else:
            import release as channels
            info = channels.check_channel(base, channel)
            if info["scope"] != "system" or info["root_version"] != catalog.get("root_version", 1):
                raise ValueError("promote a system release under the active root before provisioning")
            generation = info["generation"]
        root = role_directory(state, catalog.get("root_version", 1)) / "root.json"
        config = state / "srvpkg-system.conf"
        replace(config, f"{origin}\n{generation}\n".encode() + root.read_bytes())
    print(config, "SHA256", hashlib.sha256(config.read_bytes()).hexdigest())
    return config


def ca_config(base, origin):
    """Provision this origin and trust root through the OS image only."""
    validate_https_origin(origin)
    state = base / "private/ca"
    published = base / "public/trust/metadata/timestamp.json"
    floor = Metadata.from_bytes(published.read_bytes()).signed.version
    if floor != int((state / "generation").read_text()):
        raise ValueError("finish publishing a CA generation before creating policy")
    config = state / "ca-update.conf"
    replace(config, f"{origin}\n{floor}\n".encode() + (state / "root.json").read_bytes())
    print(config, "SHA256", hashlib.sha256(config.read_bytes()).hexdigest())
    return config


def read_catalog(state, *, publisher_state=None):
    catalog = json.loads((state / "catalog.json").read_bytes())
    if (not isinstance(catalog, dict) or type(catalog.get("version")) is not int or catalog["version"] < 0
            or not isinstance(catalog.get("packages"), dict)):
        raise ValueError("invalid publisher catalog")
    if catalog.get("scope", "profile") not in ("profile", "system"):
        raise ValueError("invalid publisher scope")
    reserved = catalog.get("reserved_version", catalog["version"])
    if type(reserved) is not int or not catalog["version"] <= reserved <= 2147483647:
        raise ValueError("invalid reserved generation")
    withdrawals = catalog.get("withdrawn_at", {})
    if not isinstance(withdrawals, dict) or any(
            type(step) is not int or not 1 <= step <= catalog["version"] for step in withdrawals.values()):
        raise ValueError("invalid withdrawal history")
    mirror_check.root_history(catalog.get("root_version", 1))
    if "offline_root" in catalog:
        # Release snapshots contain only the catalog and public tree.
        keys = role_directory(publisher_state or state, catalog.get("root_version", 1))
        if (keys / "root.pem").exists():
            raise ValueError("unexpected root private key on the publisher")
        if catalog["version"] or catalog["offline_root"] is not None:
            if hashlib.sha256((keys / "root.json").read_bytes()).hexdigest() != catalog["offline_root"]:
                raise ValueError("active root differs from offline approval")
    retired = catalog.get("withdrawn", {})
    if not isinstance(retired, dict) or retired.keys() & catalog["packages"].keys():
        raise ValueError("inconsistent withdrawal records")
    if "extras_public" in catalog and ("delegated" not in catalog or
            not isinstance(catalog["extras_public"], str) or
            not re.fullmatch(r"[0-9a-f]{64}", catalog["extras_public"])):
        raise ValueError("invalid pinned extras key")
    if "delegated" in catalog:
        ids = catalog["delegated"]
        if (catalog.get("scope", "profile") != "profile" or not isinstance(ids, list)
                or any(not isinstance(key, str) for key in ids) or ids != sorted(set(ids))
                or set(ids) - catalog["packages"].keys() - retired.keys()):
            raise ValueError("invalid delegated package assignments")
    for key, item in retired.items():
        if (not isinstance(item, dict) or not isinstance(item.get("version"), str)
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", item["version"])
                or type(item.get("revision")) is not int or item["revision"] < 1):
            raise ValueError(f"invalid withdrawal record for {key}")
    for key, entry in catalog["packages"].items():
        try:
            target = TargetFile.from_dict(entry["info"].copy(), entry["path"])
            mirror_check.archive_name(target)
            if target.custom["id"] != key or target.custom.get("scope", "profile") != catalog.get("scope", "profile"):
                raise ValueError("inconsistent publisher catalog")
            release(target.custom)
        except (AttributeError, TypeError, KeyError, ValueError) as exc:
            raise ValueError(f"invalid publisher catalog entry for {key}") from exc
    return catalog


def next_generation(catalog):
    # Channel renewals share the publisher's version space, but do not
    # change the version or contents of its working public catalog.
    version = catalog.get("reserved_version", catalog["version"]) + 1
    if version > 2147483647:
        raise ValueError("catalog generation limit reached")
    return version


def check_packages(state, pool, targets, staged=None, strict=True, destination=None, scope="profile", historical=False):
    def local_file(name, length):
        path = pool / name
        if staged and (staged / name).exists() and not path.exists() and not path.is_symlink():
            path = staged / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size != length:
            raise ValueError(f"missing, linked or wrong length archive {name}")
        return path.read_bytes()

    check_archives(state, targets, local_file, strict=strict, destination=destination, scope=scope, historical=historical)


def check_archives(state, targets, read_archive, *, strict=True, destination=None, scope="profile", historical=False):
    """Verify one bounded archive at a time, then check the whole dependency graph."""
    manifests = {}
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "package.srvpkg"
        for target in targets.values():
            name = mirror_check.archive_name(target)
            data = read_archive(name, target.length)
            if len(data) != target.length:
                raise ValueError(f"wrong length archive {name}")
            if hashlib.sha256(data).hexdigest() != target.hashes["sha256"]:
                raise ValueError(f"immutable archive mismatch for {name}")
            if strict:
                copy.write_bytes(data)
                manifest = verified_manifest(state, copy, scope, historical)
                expected = {k: manifest[k] for k in ("id", "name", "version", "revision")}
                if scope == "system":
                    expected["scope"] = "system"
                if target.custom != expected or manifest["id"] in manifests:
                    raise ValueError(f"catalog identity mismatch for {name}")
                manifests[manifest["id"]] = manifest
                if destination is not None:
                    # Copy the verified bytes. Never hard-link the live pool.
                    (destination / name).write_bytes(data)
    if strict:
        mirror_check.graph(manifests, scope)


def check(base, export_tree=None):
    state, public = base / "private", base / "public"
    with (state / "publish.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        catalog = read_catalog(state)
        check_feed(state, catalog)
        current = catalog.get("root_version", 1)
        documents = mirror_check.read_metadata(public / "metadata", current, "delegated" in catalog)
        for v in range(1, current + 1):
            if documents[f"{v}.root"] != (role_directory(state, v) / "root.json").read_bytes():
                raise ValueError("public root differs from publisher state")
        targets = mirror_check.verified_targets(documents, (state / "root.json").read_bytes(), catalog)
        if export_tree is not None:
            (export_tree / "pool").mkdir()
            (export_tree / "metadata").mkdir()
            for name, data in documents.items():
                (export_tree / "metadata" / (name + ".json")).write_bytes(data)
        check_packages(state, public / "pool", targets, scope=catalog.get("scope", "profile"),
                       destination=export_tree / "pool" if export_tree is not None else None)
        print(f'Checked generation {catalog["version"]} with {len(targets)} package(s).')


def export(base, destination):
    """Assemble a fresh application-only tree beside the chosen destination."""
    if destination.exists() or destination.is_symlink():
        raise ValueError("export destination already exists")
    if any(destination.resolve().is_relative_to((base / name).resolve()) for name in ("public", "private")):
        raise ValueError("choose a destination outside the live mirror and publisher state")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        tree = Path(work) / "mirror"
        tree.mkdir()
        check(base, tree)
        if destination.exists() or destination.is_symlink():
            raise ValueError("export destination already exists")
        durable.tree(tree)
        durable.move(tree, destination)
    print(f"Exported verified application mirror to {destination}")


def publish(base, archives, now=None, *, strict=False, dry_run=False, withdraw=(), rotate=False,
            delegate=(), reclaim=(), extras_key=None, extras_metadata=None, signed_root=None, root_sha256=None):
    state, public = base / "private", base / "public"
    pool, metadata = public / "pool", public / "metadata"
    with (state / "publish.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=state) as work:
        fcntl.flock(lock, fcntl.LOCK_EX)
        staged = Path(work)
        if dry_run and durable.pending(state):
            raise ValueError("publication pending, run repo.py recover")
        if not dry_run:
            durable.recover(state, public, state / "catalog.json", replace)
        catalog = read_catalog(state)
        check_feed(state, catalog)
        version = next_generation(catalog)
        catalog.pop("reserved_version", None)
        scope = catalog.get("scope", "profile")
        if (delegate or reclaim) and (rotate or scope == "system"):
            raise ValueError("change delegations separately on a profile mirror")
        if scope == "system" or "publisher_policy" in catalog:
            strict = True
        if "offline_root" in catalog:
            if not catalog["offline_root"]:
                raise ValueError("run accept-root before publishing")
            if rotate and signed_root is None:
                raise ValueError("rotation requires an approved offline root")
            strict = True
        if (signed_root is None) != (root_sha256 is None) or (signed_root is not None and not rotate):
            raise ValueError("supply --signed-root and --sha256 together for rotation")
        current = catalog.get("root_version", 1)
        keys = role_directory(state, current)
        if rotate:
            if not catalog["version"] or dry_run or archives or withdraw or current >= 65:
                raise ValueError("rotate a published catalog separately, up to 64 transitions")
            strict = True
        packages = catalog["packages"]
        retired = catalog.get("withdrawn", {})
        if withdraw:
            strict = True
            for key in withdraw:
                if key not in packages:
                    raise ValueError(f"cannot withdraw unlisted package {key}")
                item = packages.pop(key)["info"]["custom"]
                retired[key] = {"version": item["version"], "revision": item["revision"]}
                # Preserve the cut-off even after a newer release restores the ID.
                catalog.setdefault("withdrawn_at", {})[key] = version
            catalog["withdrawn"] = retired
        for path in archives:
            item = import_package(state, staged, path, scope)
            key = item.custom["id"]
            if key in withdraw:
                raise ValueError(f"cannot publish and withdraw {key} together")
            if key in retired:
                if release(item.custom) <= release(retired[key]):
                    raise ValueError(f"require a newer release of withdrawn package {key}")
                # Older publisher catalogs did not record withdrawal generations.
                catalog.setdefault("withdrawn_at", {}).setdefault(key, version)
                del retired[key]
            previous = packages.get(key)
            if previous and previous["path"] != item.path and release(item.custom) <= release(previous["info"]["custom"]):
                raise ValueError(f"refusing downgrade or changed release of {key}")
            packages[key] = {"path": item.path, "info": item.to_dict()}
        if not 1 <= len(packages) <= 128:
            raise ValueError("the reference catalog supports 1 to 128 package IDs")
        first_delegation = "delegated" not in catalog
        if delegate or reclaim or not first_delegation:
            assigned = set(catalog.get("delegated", []))
            if (set(delegate) & set(reclaim) or set(delegate) - packages.keys()
                    or set(reclaim) - assigned):
                raise ValueError("invalid delegation or reclaim request")
            catalog["delegated"] = sorted((assigned | set(delegate)) - set(reclaim))
            strict = True
        targets = {entry["path"]: TargetFile.from_dict(entry["info"].copy(), entry["path"])
                   for entry in packages.values()}
        if len(targets) != len(packages):
            raise ValueError("inconsistent package identities in publisher state")
        if extras_key is not None:
            if "delegated" not in catalog or not (first_delegation or rotate):
                raise ValueError("pin the extras key on first delegation or during root rotation")
            catalog["extras_public"] = read_public_key(extras_key).public_bytes_raw().hex()
        if extras_metadata is not None and ("extras_public" not in catalog or dry_run):
            raise ValueError("signed extras require a pinned key and a real publication")
        external = None
        if "extras_public" in catalog and not dry_run:
            if extras_metadata is None or not extras_metadata.is_file() or extras_metadata.stat().st_size > 65536:
                raise ValueError(f"supply signed extras metadata for generation {version}")
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(catalog["extras_public"]))
            external = SSlibKey.from_crypto(public_key), extras_metadata.read_bytes()
        check_packages(state, pool, targets, staged, strict or dry_run, scope=scope)
        if dry_run:
            for key in withdraw:
                print(f"Would withdraw {key}.")
            for key in sorted(packages):
                item = packages[key]["info"]["custom"]
                suffix = " (extras)" if key in catalog.get("delegated", ()) else ""
                print(f'{key} {item["version"]}-{item["revision"]}{suffix}')
            print(f"Would publish generation {version} with {len(packages)} package(s).")
            return
        # Stage the complete replacement before reserving the new generation.
        # Only catalog.json selects the active set of role keys.
        if rotate:
            if signed_root is not None:
                approved = mirror_keys.accept_root(state, current + 1, signed_root, root_sha256,
                                                   adopt="offline_root" not in catalog)
                catalog["offline_root"] = hashlib.sha256(approved.read_bytes()).hexdigest()
                keys = approved.parent
            else:
                replacement = staged / "roles"
                initialize_keys(replacement, ROLES, current + 1, keys)
                keys = replacement
            current += 1
            catalog["root_version"] = current
        history = [(f"{v}.root", (role_directory(state, v) / "root.json").read_bytes())
                   for v in range(1, current)]
        if not external and "delegated" in catalog and (rotate or first_delegation):
            if not (keys / "extras.pem").exists():
                generate_key(keys, "extras")
        documents = [*history, *sign_metadata(keys, version, targets, now, catalog.get("delegated"), external)]
        catalog["version"] = version
        if strict or current > 1:
            mirror_check.verified_targets(dict(documents), (state / "root.json").read_bytes(), catalog)
        for directory in (pool, metadata):
            directory.mkdir(parents=True, exist_ok=True)
        for target in targets.values():
            name = mirror_check.archive_name(target)
            if (staged / name).exists() and not (pool / name).exists():
                durable.sync(staged / name)
                durable.move(staged / name, pool / name)
        new_roles = None
        if rotate and signed_root is None:
            destination = role_directory(state, current)
            if destination.exists() or destination.is_symlink():
                raise ValueError("uncommitted role directory exists, inspect before retrying")
            durable.tree(keys)
            new_roles = (keys, destination)
        # Reserve this version before exposing it. After interruption a fresh
        # publish can skip a version but must never reuse it for different bytes.
        for directory in (pool, public, base):
            durable.sync(directory)
        durable.commit(state, public, state / "catalog.json", json.dumps(catalog).encode(), documents, replace,
                       new_roles=new_roles)
        if rotate:
            root = role_directory(state, current) / "root.json"
            print(f"Root version {current} at {root} SHA256 {hashlib.sha256(root.read_bytes()).hexdigest()}")
        print(f"Published generation {version} with {len(packages)} package(s) in {public}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=HERE / "build")
    commands = parser.add_subparsers(dest="command", required=True)
    rotation = commands.add_parser("rotate-root", help="replace all four app metadata keys and publish a signed transition")
    rotation.add_argument("--signed-root", type=Path, help="offline approval for the next root")
    rotation.add_argument("--sha256", help="independently confirmed root approval fingerprint")
    init = commands.add_parser("init", help="generate local development keys once")
    init.add_argument("--system", action="store_true", help="create a separate system-only publisher")
    init.add_argument("--offline-root", action="store_true", help="prepare an offline root request")
    commands.add_parser("root-request", help="prepare or re-export a public root request")
    sign = commands.add_parser("sign-root", help="approve a public request on a separate signer")
    sign.add_argument("request", type=Path)
    sign.add_argument("--sha256", required=True, help="independently confirmed request fingerprint")
    sign.add_argument("--adopt", action="store_true", help="migrate an existing local-root publisher")
    accept = commands.add_parser("accept-root", help="pin the signed initial root")
    accept.add_argument("root", type=Path)
    accept.add_argument("--sha256", required=True, help="independently confirmed root fingerprint")
    for name in ("hello", "postcard", "units"):
        command = commands.add_parser(name, help=f"pack {name} from the cross-build")
        command.add_argument("--revision", type=int, default=1)
        if name == "postcard":
            command.add_argument("--hello-before", type=int, help="exclusive upper Hello revision for a range")
            dependency = command.add_mutually_exclusive_group()
            dependency.add_argument("--standalone", action="store_true", help="bundle the greeting without Hello")
            dependency.add_argument("--hello-revision", type=int, help="pin the required Hello revision")
    commands.add_parser("recover", help="reconcile interrupted package and CA publications")
    commands.add_parser("check", help="verify published metadata, packages and dependency plans offline")
    commands.add_parser("export", help="copy verified application mirror to a new directory").add_argument(
        "destination", type=Path)
    publication = commands.add_parser("publish", help="add signed packages or refresh expiry")
    signer = commands.add_parser("extras-init", help="create a separate delegated signer")
    signer.add_argument("publisher", type=Path, help="trusted package publisher public PEM")
    approval = commands.add_parser("sign-extras", help="sign a complete delegated generation")
    approval.add_argument("generation", type=int)
    approval.add_argument("archives", nargs="*", type=Path)
    for command in (publication, rotation):
        command.add_argument("--extras-key", type=Path, help="pin the delegated signer's public PEM")
        command.add_argument("--extras-metadata", type=Path, help="signed extras index for the new generation")
    publication.add_argument("--strict", action="store_true", help="verify all packages and fresh install plans")
    publication.add_argument("--dry-run", action="store_true", help="preview a strict catalog without publishing")
    publication.add_argument("--delegate", action="append", default=[], metavar="ID",
                             help="assign a profile package to the extras signing role (repeatable)")
    publication.add_argument("--reclaim", action="append", default=[], metavar="ID",
                             help="return a delegated ID to the top-level targets role (repeatable)")
    publication.add_argument("--withdraw", action="append", default=[], metavar="ID",
                             help="withdraw an application from the catalog with strict checks (repeatable)")
    publication.add_argument("archives", nargs="*", type=Path)
    commands.add_parser("ca-init", help="generate independent development CA update roles")
    commands.add_parser("ca-publish", help="sign a complete CA snapshot").add_argument("bundle", type=Path)
    config = commands.add_parser("system-config", help="pin a published HTTPS system catalog for a boot image")
    config.add_argument("origin")
    config.add_argument("--channel", choices=("development", "testing", "stable"),
                        help="pin the generation served by this promoted channel")
    commands.add_parser("ca-config", help="create public OS image policy").add_argument("origin")
    commands.add_parser("tls-init", help="generate a development certificate for localhost and QEMU")
    serve = commands.add_parser("serve", help="serve the public tree on loopback")
    serve.add_argument("--https", action="store_true", help="use the certificate created by tls-init")
    serve.add_argument("--port", type=int)
    serve.add_argument("--channel", choices=("development", "testing", "stable"),
                       help="serve a verified promoted channel from this mirror's default release store")
    args = parser.parse_args()
    base = args.base.resolve()
    if args.command == "init":
        initialize(base, args.system, args.offline_root)
    elif args.command == "recover":
        print(json.dumps(recover(base)))
    elif args.command == "root-request":
        request_root(base)
    elif args.command == "sign-root":
        mirror_keys.sign_root(base, args.request, args.sha256, args.adopt)
    elif args.command == "accept-root":
        accept_initial_root(base, args.root, args.sha256)
    elif args.command == "extras-init":
        extras_init(base, args.publisher)
    elif args.command == "sign-extras":
        sign_extras(base, args.generation, args.archives)
    elif args.command == "rotate-root":
        publish(base, [], rotate=True, extras_key=args.extras_key, extras_metadata=args.extras_metadata,
                signed_root=args.signed_root, root_sha256=args.sha256)
    elif args.command == "ca-init":
        initialize_keys(base / "private/ca", ROLES)
    elif args.command == "ca-publish":
        ca_publish(base, args.bundle)
    elif args.command == "system-config":
        system_config(base, args.origin, args.channel)
    elif args.command == "ca-config":
        ca_config(base, args.origin)
    elif args.command == "tls-init":
        if not (base / "private/root.json").is_file():
            parser.error("run init before tls-init")
        mirror_tls.initialize(base / "private/tls")
    elif args.command in ("hello", "postcard", "units"):
        build_app(base, args.command, args.revision, hello_revision=getattr(args, "hello_revision", None),
                  hello_before=getattr(args, "hello_before", None), standalone=getattr(args, "standalone", False))
    elif args.command == "publish":
        publish(base, [p.resolve() for p in args.archives], strict=args.strict, dry_run=args.dry_run,
                withdraw=args.withdraw, delegate=args.delegate, reclaim=args.reclaim,
                extras_key=args.extras_key, extras_metadata=args.extras_metadata)
    elif args.command == "export":
        export(base, args.destination)
    elif args.command == "check":
        check(base)
    else:
        directory = base / "public"
        if args.channel:
            import release as channels
            channels.check_channel(base, args.channel)
            directory = base / "releases" / args.channel
        class MirrorHandler(SimpleHTTPRequestHandler):
            def translate_path(self, url):
                if url == "/publisher.feed":
                    return str(base / "public/publisher.feed")
                return super().translate_path(url)

        handler = partial(MirrorHandler, directory=str(directory))
        port = args.port if args.port is not None else (8443 if args.https else 8080)
        with ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
            scheme = "http"
            if args.https:
                tls = mirror_tls.context(base / "private/tls")
                server.socket = tls.wrap_socket(server.socket, server_side=True)
                scheme = "https"
            print(f"Serving {scheme}://127.0.0.1:{server.server_port}", flush=True)
            server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RepositoryError, subprocess.CalledProcessError) as error:
        sys.exit(f"repo: {error}")
