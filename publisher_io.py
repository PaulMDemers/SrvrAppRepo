"""Durable publisher writes. Call transaction helpers only under the publisher lock."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

PENDING = ".publication.json"


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def tree(path):
    if path.is_symlink():
        raise ValueError("linked publication file")
    if path.is_dir():
        for child in path.iterdir():
            tree(child)
    sync(path)


def replace(path, data):
    # Public metadata has an exact file inventory. Retry the same private
    # staging name after a crash, while the publisher lock excludes writers.
    metadata = path.parent.name == "metadata" and path.suffix == ".json"
    if metadata:
        tmp = path.with_name(".writing-" + path.name)
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    else:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".write-")
    try:
        with os.fdopen(fd, "wb") as stream:
            if path.parent.name == "pool" or path.name == "publisher.feed":
                os.fchmod(stream.fileno(), 0o644)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        sync(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def move(source, destination):
    source.rename(destination)
    sync(destination.parent)
    if source.parent != destination.parent:
        sync(source.parent)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def current(path):
    return digest(path.read_bytes()) if path.exists() else None


def pending(state):
    return (state / PENDING).exists() or (state / PENDING).is_symlink()


def commit(state, public, reservation, data, documents, write, *, new_roles=None):
    """The synced reservation is the commit point. Timestamp is published last."""
    if pending(state) or documents[-1][0] != "timestamp":
        raise ValueError("unresolved publication or invalid publication order")
    roles = new_roles[1].name if new_roles else None
    body = json.dumps(dict(roles=roles, before=current(reservation), after=digest(data),
                           files=[(name, content.hex()) for name, content in documents])).encode()
    replace(state / PENDING, digest(body).encode() + b"\n" + body)
    if new_roles:
        move(*new_roles)
    write(reservation, data)
    finish(state, public, documents, write)


def finish(state, public, documents, write):
    for name, data in documents:
        write(public / "metadata" / (name + ".json"), data)
    (state / PENDING).unlink()
    sync(state)


def recover(state, public, reservation, write):
    if not pending(state):
        return "clean"
    path = state / PENDING
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 << 20:
        raise ValueError("invalid publication journal")
    checksum, _, body = path.read_bytes().partition(b"\n")
    if checksum != digest(body).encode():
        raise ValueError("damaged publication journal")
    journal = json.loads(body)
    actual = current(reservation)
    if actual == journal["before"]:
        # A local rotation may have moved its new keys before the crash.
        # Keep them for inspection without blocking retry. Offline approval
        # directories are never moved by the publication transaction.
        roles = journal.get("roles")
        if roles:
            if not re.fullmatch(r"roles-[1-9][0-9]?", roles):
                raise ValueError("invalid pending role directory")
            path_roles = state / roles
            if path_roles.exists() or path_roles.is_symlink():
                root = dict(journal["files"])[roles[6:] + ".root"]
                if (path_roles.is_symlink() or not (path_roles / "root.pem").is_file()
                        or (path_roles / "root.json").read_bytes() != bytes.fromhex(root)):
                    raise ValueError("uncommitted local rotation differs from journal")
                move(path_roles, state / (".unused-" + roles + "-" + digest(bytes.fromhex(root))))
        # No metadata is exposed until the reservation is durable.
        path.unlink()
        sync(state)
        return "uncommitted"
    if actual != journal["after"]:
        raise ValueError("publication journal conflicts with generation reservation")
    documents = [(name, bytes.fromhex(data)) for name, data in journal["files"]]
    if not documents or documents[-1][0] != "timestamp" or any(
            not re.fullmatch(r"(?:[1-9][0-9]?\.root|extras|targets|snapshot|timestamp)", name)
            for name, _ in documents):
        raise ValueError("invalid publication journal metadata")
    sync(state)
    finish(state, public, documents, write)
    return "completed"
