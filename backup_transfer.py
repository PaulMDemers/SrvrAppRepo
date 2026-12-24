"""Bounded, signed file exchange for backup services."""
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
import re
import ssl
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import backup_state as records
from release_monitor import private_path

PUBLIC = re.compile("[0-9a-f]{64}")
ERRORS = (ValueError, TypeError, OSError, http.client.HTTPException, UnsupportedAlgorithm, RecursionError)


class TransferError(ValueError):
    """A fixed diagnostic safe for structured worker output."""


def require(condition, message):
    if not condition:
        raise TransferError(message)


def diagnostic(error):
    if isinstance(error, TransferError):
        return str(error)
    if isinstance(error, ssl.SSLCertVerificationError):
        return "HTTPS certificate verification failed"
    if isinstance(error, (OSError, http.client.HTTPException)):
        return "check connectivity, permissions and worker locks"
    return "invalid key, status or receipt"


def keygen(directory, key_file):
    directory.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    with (directory / key_file).open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        stream.flush()
        os.fsync(stream.fileno())
    records.sync_directory(directory)
    return dict(status="created", public_key=key.public_key().public_bytes_raw().hex())


def signing_key(key_dir, key_file):
    path = key_dir / key_file
    require(private_path(key_dir, directory=True) and private_path(path) and path.stat().st_size <= 4096,
            "expected a private signing key")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    require(isinstance(key, Ed25519PrivateKey), "expected an Ed25519 signing key")
    return key


def message(domain, payload):
    return domain + json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sign(domain, payload, key):
    return dict(payload, signature=key.sign(message(domain, payload)).hex())


def verify(domain, packet, public, fields, kind):
    require(PUBLIC.fullmatch(public), "invalid public key")
    require(isinstance(packet, dict) and set(packet) == fields | {"signature"}
            and type(packet["schema"]) is int and packet["schema"] == 1 and isinstance(packet["signature"], str)
            and re.fullmatch("[0-9a-f]{128}", packet["signature"]), "invalid signed packet")
    data = {k: packet[k] for k in fields}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            bytes.fromhex(packet["signature"]), message(domain, data))
    except InvalidSignature as error:
        raise TransferError(kind + " signature mismatch") from error


@contextmanager
def locked(directory):
    require(private_path(directory, directory=True), "expected a private directory")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def separate(*paths):
    for i, path in enumerate(paths):
        for other in paths[:i]:
            require(not path.resolve().is_relative_to(other.resolve())
                    and not other.resolve().is_relative_to(path.resolve()), "use separate directories")


def download(url, ca_file, limit):
    endpoint = urlsplit(url)
    require(endpoint.scheme == "https" and endpoint.hostname and endpoint.username is None
            and not endpoint.fragment and not endpoint.query and endpoint.path.startswith("/"),
            "expected an HTTPS URL without credentials, query or fragment")
    context = ssl.create_default_context(cafile=ca_file)
    client = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, context=context, timeout=20)
    try:
        client.request("GET", endpoint.path, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        response = client.getresponse()
        require(response.status == 200, "packet download failed")
        return response.read(limit + 1)
    finally:
        client.close()


def decode(raw, limit):
    require(0 < len(raw) <= limit, "invalid packet size")
    packet = json.loads(raw)
    # Require the unique wire encoding produced by records.save, including
    # its final newline. Reject duplicate keys and trailing input.
    require(raw == (json.dumps(packet, sort_keys=True, allow_nan=False) + "\n").encode(), "invalid packet encoding")
    return packet


def fetch(filename, limit, *, url=None, ca_file=None, inbox=None):
    require((inbox is None) != (url is None) and (url or ca_file is None), "choose one transfer source")
    if inbox is not None:
        source = inbox / filename
        require(private_path(inbox, directory=True) and private_path(source), "missing signed packet")
        with source.open("rb") as stream:
            raw = stream.read(limit + 1)
    else:
        raw = download(url, ca_file, limit)
    return decode(raw, limit)
