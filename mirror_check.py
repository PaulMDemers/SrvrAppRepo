"""Offline consistency checks for the reference application mirror."""

from datetime import datetime, timezone
import re

from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Metadata, Root, Snapshot, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer


def require(condition, message):
    if not condition:
        raise ValueError(message)


ROLES = (("root", "1.root", Root, 4096),
         ("timestamp", "timestamp", Timestamp, 2048),
         ("snapshot", "snapshot", Snapshot, 2048),
         ("targets", "targets", Targets, 65536))


def read_metadata(metadata):
    documents = {}
    for _, name, _, limit in ROLES:
        path = metadata / (name + ".json")
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
                f"missing, linked or oversized {name}.json")
        documents[name] = path.read_bytes()
    return documents


def verified_targets(documents, pinned_root, catalog, now=None):
    """Check the signed metadata against the local root and reserved generation."""
    now = now or datetime.now(timezone.utc)
    roles = {}
    for role, name, kind, limit in ROLES:
        data = documents[name]
        require(len(data) <= limit, f"oversized {name}.json")
        if role == "root":
            require(data == pinned_root, "public root differs from the pinned root")
        try:
            document = Metadata.from_bytes(data)
            require(isinstance(document.signed, kind), f"wrong role in {name}.json")
            require(document.to_bytes(JSONSerializer(compact=True)) == data, f"noncompact {role} metadata")
            roles[role] = document.signed
            roles["root"].verify_delegate(role, document.signed_bytes, document.signatures)
        except RepositoryError as exc:
            raise ValueError(f"invalid {role} metadata: {exc}") from exc
        require(not document.signed.is_expired(now), f"expired {role} metadata")
        expected = 1 if role == "root" else catalog["version"]
        require(document.signed.version == expected, f"{role} version differs from publisher state")
    require(set(roles["snapshot"].meta) == {"targets.json"}, "unexpected snapshot entries")
    for role, link in (("snapshot", roles["timestamp"].snapshot_meta),
                       ("targets", roles["snapshot"].meta["targets.json"])):
        require(link.version == roles[role].version and link.length and set(link.hashes or {}) == {"sha256"},
                f"invalid {role} metadata link")
        try:
            link.verify_length_and_hashes(documents[role])
        except RepositoryError as exc:
            raise ValueError(f"{role} metadata mismatch") from exc
    targets = roles["targets"].targets
    packages = catalog["packages"]
    require(1 <= len(targets) <= 128 and len(targets) == len(packages), "catalog package count mismatch")
    seen = set()
    for key, entry in packages.items():
        item = targets.get(entry["path"])
        require(item and item.path not in seen and item.to_dict() == entry["info"] and
                isinstance(item.custom, dict) and item.custom.get("id") == key,
                f"public catalog differs from publisher state for {key}")
        seen.add(item.path)
    return targets


def archive_name(target):
    path = target.path
    match = re.fullmatch(r"pool/([0-9a-f]{64})\.srvpkg", path)
    require(match and target.hashes == {"sha256": match[1]} and 0 < target.length <= 36 << 20,
            "invalid content-addressed package target")
    return path.removeprefix("pool/")


def graph(manifests):
    """Check the native planner's limits for every fresh install, counting shared nodes once."""
    owners, sizes = {}, {}
    for package, item in manifests.items():
        app = item["applications"][0]["id"]
        require(app not in owners, f"application {app} claimed by {owners.get(app)} and {package}")
        owners[app] = package
        # The native planner budgets tar headers, block padding and two end blocks.
        sizes[package] = 1024 + sum(512 + ((f.get("size", 0) + 511) // 512) * 512 for f in item["files"])
        for pin in item["requires"]:
            dependency = manifests.get(pin["id"])
            release = f'{pin["id"]} {pin["version"]}-{pin["revision"]}'
            require(dependency and all(dependency[k] == pin[k] for k in ("version", "revision")),
                    f"{package} requires {release}, which is unavailable")

    def visit(package, stack, seen):
        if package in stack:
            raise ValueError("dependency cycle: " + " -> ".join(stack + [package]))
        if package in seen:
            return
        seen.add(package)
        require(len(seen) <= 16, f"{stack[0] if stack else package} needs more than 16 downloads")
        for pin in manifests[package]["requires"]:
            visit(pin["id"], stack + [package], seen)

    for package in manifests:
        seen = set()
        visit(package, [], seen)
        require(sum(sizes[key] for key in seen) <= 64 << 20, f"{package} exceeds 64 MiB of expanded archives")
