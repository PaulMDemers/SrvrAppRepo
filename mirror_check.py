"""Offline consistency checks for the reference application mirror."""

from datetime import datetime, timezone
import re

from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Metadata, Root, Snapshot, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer


def require(condition, message):
    if not condition:
        raise ValueError(message)


ROLES = (("timestamp", "timestamp", Timestamp, 2048),
         ("snapshot", "snapshot", Snapshot, 2048),
         ("targets", "targets", Targets, 65536))


def root_history(version):
    require(type(version) is int and 1 <= version <= 65, "invalid root version")
    return [("root", f"{i}.root", Root, 4096) for i in range(1, version + 1)]


def index_roles(delegated):
    if delegated:
        return (*ROLES, ("extras", "extras", Targets, 65536))
    return ROLES


def read_metadata(metadata, version=1, delegated=False):
    documents = {}
    for _, name, _, limit in (*root_history(version), *index_roles(delegated)):
        path = metadata / (name + ".json")
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
                f"missing, linked or oversized {name}.json")
        documents[name] = path.read_bytes()
    return documents


def verified_index(documents, pinned_root, current, delegated, *, pin_version=1, now=None):
    """Verify the static tree from a public root pin, without any publisher state."""
    now = now or datetime.now(timezone.utc)
    roles = {}
    roots = root_history(current)
    require(type(pin_version) is int and 1 <= pin_version <= current, "pinned root outside published history")
    require(documents[f"{pin_version}.root"] == pinned_root, "public root differs from the pinned root")
    for role, name, kind, limit in (*roots, *index_roles(delegated)):
        data = documents[name]
        require(len(data) <= limit, f"oversized {name}.json")
        try:
            document = Metadata.from_bytes(data)
            require(isinstance(document.signed, kind), f"wrong role in {name}.json")
            require(document.to_bytes(JSONSerializer(compact=True)) == data, f"noncompact {role} metadata")
            if role == "root" and "root" in roles:
                require(len(document.signatures) == 2, "expected two root signatures")
                roles["root"].verify_delegate("root", document.signed_bytes, document.signatures)
                require(roles["root"].roles["root"].keyids != document.signed.roles["root"].keyids,
                        "root key did not change")
            roles[role] = document.signed
            parent = roles["targets"] if role == "extras" else roles["root"]
            if role == "extras":
                require(parent.delegations and list(parent.delegations.roles or {}) == ["extras"]
                        and len(document.signatures) == 1, "invalid extras authority")
                # An external signer may use another TUF profile. Reject fields
                # the native parser cannot represent before publishing a snapshot.
                child = Targets(document.signed.version, expires=document.signed.expires,
                                targets=document.signed.targets)
                expected = Metadata(child, signatures=document.signatures)
                require(expected.to_bytes(JSONSerializer(compact=True)) == data,
                        "unsupported delegated metadata")
            parent.verify_delegate(role, document.signed_bytes, document.signatures)
        except RepositoryError as exc:
            raise ValueError(f"invalid {role} metadata: {exc}") from exc
        if role != "root" or name == roots[-1][1]:
            require(not document.signed.is_expired(now), f"expired {role} metadata")
        expected = int(name.split(".")[0]) if role == "root" else roles["timestamp"].version
        require(document.signed.version == expected, f"inconsistent {role} version")
    indexes = ["targets", "extras"] if delegated else ["targets"]
    require(set(roles["snapshot"].meta) == {name + ".json" for name in indexes}, "unexpected snapshot entries")
    links = [(name, roles["snapshot"].meta[name + ".json"]) for name in indexes]
    for role, link in [("snapshot", roles["timestamp"].snapshot_meta), *links]:
        require(link.version == roles[role].version and link.length and set(link.hashes or {}) == {"sha256"},
                f"invalid {role} metadata link")
        try:
            link.verify_length_and_hashes(documents[role])
        except RepositoryError as exc:
            raise ValueError(f"{role} metadata mismatch") from exc
    targets = dict(roles["targets"].targets)
    authority = roles["targets"].delegations
    if delegated:
        extras = roles["extras"].targets
        role = authority.roles["extras"]
        require(not roles["extras"].delegations and role.paths == sorted(extras)
                and not targets.keys() & extras.keys() and role.threshold == 1 and role.terminating
                and len(role.keyids) == 1 and set(role.keyids) == set(authority.keys)
                and role.keyids[0] not in roles["root"].keys, "invalid extras delegation")
        targets.update(extras)
    else:
        require(authority is None, "unexpected delegation")
    require(1 <= len(targets) <= 128, "catalog package count mismatch")
    return roles, targets


def verified_targets(documents, pinned_root, catalog, now=None):
    """Check published targets against the publisher's reserved generation and assignments."""
    delegated = "delegated" in catalog
    roles, targets = verified_index(documents, pinned_root, catalog.get("root_version", 1), delegated, now=now)
    require(roles["timestamp"].version == catalog["version"], "timestamp version differs from publisher state")
    packages = catalog["packages"]
    if delegated:
        expected = sorted(packages[key]["path"] for key in catalog["delegated"] if key in packages)
        require(expected == sorted(roles["extras"].targets), "invalid extras delegation")
        if "extras_public" in catalog:
            authority = roles["targets"].delegations
            role = authority.roles["extras"]
            require(authority.keys[role.keyids[0]].keyval["public"] == catalog["extras_public"],
                    "extras authority differs from pinned signer")
    require(len(targets) == len(packages), "catalog package count mismatch")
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


def release_tuple(item, prefix=""):
    return (*map(int, item[prefix + "version"].split(".")), item[prefix + "revision"])


def graph(manifests, scope="profile"):
    """Check the native planner's limits for every fresh install, counting shared nodes once."""
    owners, sizes, paths = {}, {}, {}
    for package, item in manifests.items():
        for application in item["applications"]:
            app = application["id"]
            require(app not in owners, f"application {app} claimed by {owners.get(app)} and {package}")
            owners[app] = package
        if scope == "system":
            for entry in item["files"]:
                path = entry["path"]
                directory = entry["type"] == "directory"
                previous = paths.get(path.lower())
                shared = directory and previous == (path, True) and not path.startswith("apps/")
                require(previous is None or shared, f"system ownership conflict at {path}")
                paths[path.lower()] = (path, directory)
        # The native planner budgets tar headers, block padding and two end blocks.
        sizes[package] = 1024 + sum(512 + ((f.get("size", 0) + 511) // 512) * 512 for f in item["files"])
        for pin in item["requires"]:
            dependency = manifests.get(pin["id"])
            release = f'{pin["id"]} {pin["version"]}-{pin["revision"]}'
            matches = dependency and release_tuple(dependency) == release_tuple(pin)
            if "before_version" in pin:
                release += f' up to but excluding {pin["before_version"]}-{pin["before_revision"]}'
                matches = dependency and release_tuple(pin) <= release_tuple(dependency) < release_tuple(pin, "before_")
            require(matches, f"{package} requires {release}, which is unavailable")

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
        if scope == "system":
            total = sum(manifests[key]["payload"]["unpacked_size"] for key in seen)
            require(total <= 256 << 20, f"{package} exceeds 256 MiB of expanded archives")
        else:
            require(sum(sizes[key] for key in seen) <= 64 << 20, f"{package} exceeds 64 MiB of expanded archives")
