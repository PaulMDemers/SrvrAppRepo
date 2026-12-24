"""Top-level key handling and the public file exchange for offline TUF roots."""

from datetime import datetime, timedelta, timezone
import fcntl
import publisher_io as durable
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Metadata, Root
from tuf.api.serialization.json import JSONSerializer


ROLES = ("root", "targets", "snapshot", "timestamp")
ONLINE = ROLES[1:]
SERIALIZER = JSONSerializer(compact=True)


def role_signer(state, role):
    key = (state / (role + ".pem")).read_bytes()
    return CryptoSigner(serialization.load_pem_private_key(key, password=None))


def generate_key(state, name):
    key = Ed25519PrivateKey.generate()
    with (state / (name + ".pem")).open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        stream.flush()
        os.fsync(stream.fileno())
    return key


def role_directory(state, version):
    return state if version == 1 else state / f"roles-{version}"


def _exchange_file(path, expected):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4096:
        raise ValueError("expected a public root document of at most 4096 bytes")
    data = path.read_bytes()
    if not expected or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("root exchange SHA256 mismatch")
    return data


def _save_once(path, data):
    # A retry can recover a missing export, never replace an approved version.
    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        staged = Path(work) / "new"
        staged.write_bytes(data)
        durable.sync(staged)
        try:
            os.link(staged, path)
            durable.sync(path.parent)
        except FileExistsError:
            if path.is_symlink() or path.read_bytes() != data:
                raise ValueError(f"conflicting root exchange file at {path}")
    return path


def _export(path, data):
    _save_once(path, data)
    print(path, "SHA256", hashlib.sha256(data).hexdigest())
    return path


def _request(state, version, keys):
    previous = None
    if version > 1:
        old = Metadata.from_bytes((role_directory(state, version - 1) / "root.json").read_bytes()).signed
        previous = old.keys[old.roles["root"].keyids[0]].keyval["public"]
    return {"version": version, "previous": previous,
            "keys": {name: role_signer(keys, name).public_key.keyval["public"] for name in ONLINE}}


def _encode(request):
    return json.dumps(request, sort_keys=True, separators=(",", ":")).encode()


def prepare_root(state, version):
    """Publisher lock held. Keep proposed keys outside the active selection."""
    if not 1 <= version <= 65:
        raise ValueError("at most 64 root transitions are supported")
    keys = role_directory(state, version)
    if version > 1 and not keys.exists():
        with tempfile.TemporaryDirectory(dir=state) as work:
            staged = Path(work) / "roles"
            staged.mkdir(mode=0o700)
            for role in ONLINE:
                generate_key(staged, role)
            (staged / "request.json").write_bytes(_encode(_request(state, version, staged)))
            durable.tree(staged)
            durable.move(staged, keys)
    if keys.is_symlink() or (keys / "root.pem").exists():
        raise ValueError("expected a prepared directory with online keys only")
    data = _encode(_request(state, version, keys))
    if version == 1:
        _save_once(keys / "request.json", data)
    elif (keys / "request.json").read_bytes() != data:
        raise ValueError("prepared root request differs from role keys")
    return _export(state.parent / f"request-{version}.json", data)


def _parse_request(data):
    request = json.loads(data)
    if (not isinstance(request, dict) or set(request) != {"version", "previous", "keys"}
            or type(request["version"]) is not int or not 1 <= request["version"] <= 65
            or not isinstance(request["keys"], dict) or set(request["keys"]) != set(ONLINE)
            or _encode(request) != data):
        raise ValueError("invalid root request")
    values = list(request["keys"].values())
    if request["version"] > 1:
        values.append(request["previous"])
    elif request["previous"] is not None:
        raise ValueError("initial root cannot have a predecessor")
    if any(not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key) for key in values) or \
            len(set(values)) != len(values):
        raise ValueError("expected distinct public Ed25519 keys")
    return request


def _root(request, authority, expiry):
    root = Root(version=request["version"], consistent_snapshot=False, expires=expiry)
    root.add_key(authority, "root")
    for role, raw in request["keys"].items():
        root.add_key(SSlibKey.from_crypto(Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw))), role)
    if len(root.keys) != len(ROLES) or authority.keyval["public"] == request["previous"]:
        raise ValueError("expected a distinct new root key")
    return root


def sign_root(base, path, expected, adopt=False):
    """On a dedicated offline machine, issue exactly one root per version."""
    data = _exchange_file(path, expected)
    request = _parse_request(data)
    version = request["version"]
    vault = base / "private"
    if (vault.is_symlink() or any((parent / "private" / "catalog.json").exists()
                                  for parent in base.resolve().parents)
            or any((vault / name).exists() for name in ("catalog.json", "publisher.pub", "root.pem"))):
        raise ValueError("use a dedicated offline root signer")
    vault.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (vault / "sign.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        destination = vault / f"root-{version}"
        if destination.exists():
            if (destination / "request.json").read_bytes() != data:
                raise ValueError("a different root request was already approved for this version")
        else:
            if (base / f"{version}.root.json").exists() or any(
                    (vault / f"root-{n}").exists() for n in range(version + 1, 66)):
                raise ValueError("incomplete signer history, restore the latest backup")
            previous = None
            if adopt:
                if version == 1 or any(vault.glob("root-*")):
                    raise ValueError("adopt only an existing publisher on a fresh signer")
            elif version > 1:
                previous = role_signer(vault / f"root-{version - 1}", "root")
                if previous.public_key.keyval["public"] != request["previous"]:
                    raise ValueError("root request belongs to a different signer")
            elif any(vault.glob("root-*")):
                raise ValueError("signer already contains a root history")
            with tempfile.TemporaryDirectory(dir=vault) as work:
                staged = Path(work) / "approval"
                staged.mkdir(mode=0o700)
                signer = CryptoSigner(generate_key(staged, "root"))
                expiry = datetime.now(timezone.utc) + timedelta(days=365)
                document = Metadata(_root(request, signer.public_key, expiry))
                document.sign(signer)
                if previous is not None:
                    document.sign(previous, append=True)
                (staged / "request.json").write_bytes(data)
                (staged / "root.json").write_bytes(document.to_bytes(SERIALIZER))
                durable.tree(staged)
                durable.move(staged, destination)
        approved = (destination / "root.json").read_bytes()
        key = role_signer(destination, "root").public_key
        document = Metadata.from_bytes(approved)
        if key.keyid not in document.signed.roles["root"].keyids:
            raise ValueError("signer key differs from approval, restore the latest backup")
        return _export(base / f"{version}.root.json", approved)


def accept_root(state, version, path, expected, adopt=False):
    """Publisher lock held. Reconstruct the native root profile before accepting."""
    keys = role_directory(state, version)
    data = _exchange_file(path, expected)
    if keys.is_symlink() or (keys / "root.pem").exists():
        raise ValueError("refusing local signing material in an offline root directory")
    request = _parse_request((keys / "request.json").read_bytes())
    if request != _request(state, version, keys):
        raise ValueError("prepared root request differs from role keys")
    try:
        document = Metadata.from_bytes(data)
        root = document.signed
        if not isinstance(root, Root) or root.is_expired() or len(root.roles["root"].keyids) != 1:
            raise ValueError("invalid or expired offline root")
        authority = root.keys[root.roles["root"].keyids[0]]
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority.keyval["public"]))
        rebuilt = _root(request, SSlibKey.from_crypto(public), root.expires)
        if Metadata(rebuilt, signatures=document.signatures).to_bytes(SERIALIZER) != data:
            raise ValueError("offline root differs from the canonical request")
        root.verify_delegate("root", document.signed_bytes, document.signatures)
        if version > 1:
            old = role_directory(state, version - 1)
            if adopt:
                if len(document.signatures) != 1:
                    raise ValueError("expected a new signer approval for migration")
                document.sign(role_signer(old, "root"), append=True)
            prior = Metadata.from_bytes((old / "root.json").read_bytes()).signed
            prior.verify_delegate("root", document.signed_bytes, document.signatures)
        if len(document.signatures) != (1 if version == 1 else 2):
            raise ValueError("unexpected offline root signature count")
    except (RepositoryError, KeyError, TypeError) as exc:
        raise ValueError(f"invalid offline root: {exc}") from exc
    return _export(keys / "root.json", document.to_bytes(SERIALIZER))
