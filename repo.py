#!/usr/bin/env python3
"""Build a local, static SrvrOS profile package repository."""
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

import mirror_tls

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

HERE = Path(__file__).resolve().parent
OS = Path(os.environ.get("SRVROS", HERE.parent / "SrvrOS")).resolve()
ROLES = ("root", "targets", "snapshot", "timestamp")
SERIALIZER = JSONSerializer(compact=True)


def replace(path, data):
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        temporary = Path(stage) / "new"
        temporary.write_bytes(data)
        os.replace(temporary, path)


def signed(role, state):
    key = (state / (role.type + ".pem")).read_bytes()
    signer = CryptoSigner(serialization.load_pem_private_key(key, password=None))
    metadata = Metadata(role)
    metadata.sign(signer)
    return metadata.to_bytes(SERIALIZER)


def initialize_keys(state, roles):
    state.mkdir(mode=0o700, parents=True)
    root = Root(consistent_snapshot=False, expires=datetime.now(timezone.utc) + timedelta(days=365))
    for name in roles:
        key = Ed25519PrivateKey.generate()
        with (state / (name + ".pem")).open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        if name == "publisher":
            (state / "publisher.hex").write_text(key.public_key().public_bytes_raw().hex() + "\n")
            (state / "publisher.pub").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        else:
            root.add_key(CryptoSigner(key).public_key, name)
    (state / "root.json").write_bytes(signed(root, state))


def initialize(base):
    state = base / "private"
    initialize_keys(state, (*ROLES, "publisher"))
    (state / "catalog.json").write_text('{"version":0,"packages":{}}')
    for filename in ("root.json", "publisher.hex"):
        print(filename, "SHA256", hashlib.sha256((state / filename).read_bytes()).hexdigest())


def package_tool(*args):
    return subprocess.check_output([sys.executable, OS / "tools/srvpkg.py", *args], cwd=OS)


def build_app(base, name, revision, *, hello_revision=None, standalone=False, executable=None):
    assets = HERE / "packages" / name
    recipe = json.loads((assets / "recipe.json").read_bytes())
    recipe["revision"] = revision
    if standalone:
        if name != "postcard" or hello_revision is not None:
            raise ValueError("standalone Postcard cannot pin Hello")
        recipe["requires"] = []
    if hello_revision is not None:
        if name != "postcard" or not 1 <= hello_revision <= 2147483647:
            raise ValueError("expected a positive Hello revision for Postcard")
        recipe["requires"][0]["revision"] = hello_revision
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
        shutil.copyfile(assets / "manifest.json", contents / "manifest.json")
        source = work / "recipe.json"
        source.write_text(json.dumps(recipe))
        package_tool("pack", source, payload, "-o", out, "--sign-key", base / "private/publisher.pem")
    print(out)
    return out


def hello(base, revision):
    return build_app(base, "hello", revision)


def release(item):
    return (*map(int, item["version"].split(".")), item["revision"])


def import_package(state, pool, filename):
    # Verify the same private copy we hash, inspect, and publish.
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        staged = Path(tmp) / "input.srvpkg"
        if not filename.is_file() or filename.stat().st_size > 36 << 20:
            raise ValueError("expected a profile package of at most 36 MiB")
        shutil.copyfile(filename, staged)
        package_tool("verify", staged, "--trusted-key", state / "publisher.pub")
        manifest = json.loads(package_tool("inspect", staged))["manifest"]
        if manifest["scope"] != "profile" or any(f.get("size", 0) > 16 << 20 for f in manifest["files"]):
            raise ValueError("unsupported profile payload")
        data = staged.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        path = pool / (digest + ".srvpkg")
        if path.exists():
            if path.read_bytes() != data:
                raise ValueError("immutable archive mismatch")
        else:
            os.link(staged, path)
    target = TargetFile.from_data("pool/" + path.name, data, ["sha256"])
    target.unrecognized_fields["custom"] = {k: manifest[k] for k in ("id", "name", "version", "revision")}
    return target


def sign_metadata(state, version, targets, now):
    now = now or datetime.now(timezone.utc)
    root = (state / "root.json").read_bytes()
    if Metadata.from_bytes(root).signed.is_expired(now):
        raise ValueError("development root expired")
    index = signed(Targets(version, expires=now + timedelta(days=30), targets=targets), state)
    if len(index) > 65536:
        raise ValueError("catalog exceeds the native 64 KiB limit")
    snapshot = signed(Snapshot(version, expires=now + timedelta(days=7),
                               meta={"targets.json": MetaFile.from_data(version, index, ["sha256"])}), state)
    timestamp = signed(Timestamp(version, expires=now + timedelta(days=1),
                                 snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"])), state)
    return (("1.root", root), ("targets", index), ("snapshot", snapshot), ("timestamp", timestamp))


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
        replace(generation, str(version).encode())
        for name, content in documents:
            replace(public / "metadata" / (name + ".json"), content)
        print(f"Published CA generation {version} with {stats['x509']} roots, SHA256 {digest}")


def ca_config(base, origin):
    """Provision this origin and trust root through the OS image only."""
    match = re.fullmatch(r"https://([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?", origin)
    if not match or not 1 <= int(match[2] or "443") <= 65535:
        raise ValueError("expected an HTTPS origin without a path")
    if not re.search("[A-Za-z]", match[1]):
        ipaddress.IPv4Address(match[1])
    elif not all(0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
                 for label in match[1].split(".")):
        raise ValueError("expected an ASCII DNS name")
    state = base / "private/ca"
    published = base / "public/trust/metadata/timestamp.json"
    floor = Metadata.from_bytes(published.read_bytes()).signed.version
    if floor != int((state / "generation").read_text()):
        raise ValueError("finish publishing a CA generation before creating policy")
    config = state / "ca-update.conf"
    replace(config, f"{origin}\n{floor}\n".encode() + (state / "root.json").read_bytes())
    print(config, "SHA256", hashlib.sha256(config.read_bytes()).hexdigest())
    return config


def publish(base, archives, now=None):
    state, public = base / "private", base / "public"
    pool, metadata = public / "pool", public / "metadata"
    for directory in (pool, metadata):
        directory.mkdir(parents=True, exist_ok=True)
    with (state / "publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        catalog = json.loads((state / "catalog.json").read_bytes())
        version = catalog["version"] + 1
        packages = catalog["packages"]
        for path in archives:
            item = import_package(state, pool, path)
            key = item.custom["id"]
            previous = packages.get(key)
            if previous and previous["path"] != item.path and release(item.custom) <= release(previous["info"]["custom"]):
                raise ValueError(f"refusing downgrade or changed release of {key}")
            packages[key] = {"path": item.path, "info": item.to_dict()}
        if not 1 <= len(packages) <= 128:
            raise ValueError("the reference catalog supports 1 to 128 package IDs")
        targets = {entry["path"]: TargetFile.from_dict(entry["info"].copy(), entry["path"])
                   for entry in packages.values()}
        for path, target in targets.items():
            target.verify_length_and_hashes((public / path).read_bytes())
        documents = sign_metadata(state, version, targets, now)
        # Reserve this version before exposing it. After interruption a fresh
        # publish can skip a version but must never reuse it for different bytes.
        catalog["version"] = version
        replace(state / "catalog.json", json.dumps(catalog).encode())
        for name, data in documents:
            replace(metadata / (name + ".json"), data)
        print(f"Published generation {version} with {len(targets)} package(s) in {public}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=HERE / "build")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="generate local development keys once")
    for name in ("hello", "postcard"):
        command = commands.add_parser(name, help=f"pack {name} from the cross-build")
        command.add_argument("--revision", type=int, default=1)
        if name == "postcard":
            dependency = command.add_mutually_exclusive_group()
            dependency.add_argument("--standalone", action="store_true", help="bundle the greeting without Hello")
            dependency.add_argument("--hello-revision", type=int, help="pin the required Hello revision")
    commands.add_parser("publish", help="add signed packages or refresh expiry").add_argument("archives", nargs="*", type=Path)
    commands.add_parser("ca-init", help="generate independent development CA update roles")
    commands.add_parser("ca-publish", help="sign a complete CA snapshot").add_argument("bundle", type=Path)
    commands.add_parser("ca-config", help="create public OS image policy").add_argument("origin")
    commands.add_parser("tls-init", help="generate a development certificate for localhost and QEMU")
    serve = commands.add_parser("serve", help="serve the public tree on loopback")
    serve.add_argument("--https", action="store_true", help="use the certificate created by tls-init")
    serve.add_argument("--port", type=int)
    args = parser.parse_args()
    base = args.base.resolve()
    if args.command == "init":
        initialize(base)
    elif args.command == "ca-init":
        initialize_keys(base / "private/ca", ROLES)
    elif args.command == "ca-publish":
        ca_publish(base, args.bundle)
    elif args.command == "ca-config":
        ca_config(base, args.origin)
    elif args.command == "tls-init":
        if not (base / "private/root.json").is_file():
            parser.error("run init before tls-init")
        mirror_tls.initialize(base / "private/tls")
    elif args.command in ("hello", "postcard"):
        build_app(base, args.command, args.revision, hello_revision=getattr(args, "hello_revision", None),
                  standalone=getattr(args, "standalone", False))
    elif args.command == "publish":
        publish(base, [p.resolve() for p in args.archives])
    else:
        handler = partial(SimpleHTTPRequestHandler, directory=str(base / "public"))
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
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"repo: {error}")
