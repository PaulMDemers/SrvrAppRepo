"""Release-store accounting and admission limits. Call under the release store lock."""
import json
import os
import re
import shutil
import stat

import repo

MIB = 1024 * 1024
DEFAULTS = dict(max_store_mib=0, min_free_mib=0, warn_free_mib=256)
CONFIG = ".storage.json"


def validate(policy):
    if (not isinstance(policy, dict) or policy.keys() != DEFAULTS.keys()
            or any(type(n) is not int or n < 0 for n in policy.values())):
        raise ValueError("expected nonnegative integer MiB storage settings")
    return policy


def load(store):
    path = store / CONFIG
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096:
        raise ValueError("unsafe storage policy")
    return validate(json.loads(path.read_bytes()))


def configure(store, changes, reset=False):
    path = store / CONFIG
    if reset:
        if changes:
            raise ValueError("use --reset separately from storage settings")
        path.unlink(missing_ok=True)
        return
    if not changes:
        raise ValueError("specify a storage setting or --reset")
    policy = validate({**(load(store) or DEFAULTS), **changes})
    data = json.dumps(policy, sort_keys=True).encode()
    if len(data) > 4096:
        raise ValueError("oversized storage policy")
    repo.replace(path, data)


def generations(store, ceiling):
    """Identify complete and interrupted generations without following channel links."""
    releases, pending = {}, set()
    for path in store.iterdir():
        if not path.name.startswith(("generation-", ".gc-")):
            continue
        match = re.fullmatch(r"generation-([1-9][0-9]*)|\.gc-([1-9][0-9]*)-[0-9a-f]{64}", path.name)
        if not match or path.is_symlink():
            raise ValueError(f"unmanaged generation name {path}")
        number = int(match[1] or match[2])
        if number > ceiling or number in releases:
            raise ValueError(f"conflicting or unreserved generation {number}")
        releases[number] = path
        if match[2]:
            pending.add(number)
    return releases, pending


def measure(directory, device, depth=0):
    """Sum the regular files in one generation, including any remaining GC files."""
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_dev != device or depth > 2:
        raise ValueError(f"unsafe release directory {directory}")
    total = 0
    for entry in directory.iterdir():
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            total += measure(entry, device, depth + 1)
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_dev == device:
            total += info.st_size
        else:
            raise ValueError(f"unsafe release file {entry}")
    return total


def inventory(store, publisher):
    paths, pending = generations(store, publisher.get("reserved_version", publisher["version"]))
    device = store.stat().st_dev
    return {n: measure(path, device) for n, path in paths.items()}, pending


def headroom(policy, free, used):
    reserve = policy["min_free_mib"] * MIB
    cap = policy["max_store_mib"] * MIB
    available = max(0, free - reserve)
    warnings = []
    if free <= reserve:
        warnings.append("free-space-reserve")
    elif available < policy["warn_free_mib"] * MIB:
        warnings.append("low-free-space")
    if cap:
        available = min(available, max(0, cap - used))
        if used >= cap:
            warnings.append("store-limit")
        elif 10 * used >= 9 * cap:
            warnings.append("near-store-limit")
    return available, warnings


def report(store, publisher, active, policy, *, details=False):
    sizes, pending = inventory(store, publisher)
    live = set(active.values()) - {0}
    if not live <= sizes.keys() - pending:
        raise ValueError("dangling release channel")
    usage = shutil.disk_usage(store)
    used = sum(sizes.values())
    available, warnings = headroom(policy, usage.free, used)
    status = "limit" if not available else "warning" if warnings else "ok"
    result = dict(status=status, warnings=warnings, policy=policy,
                  filesystem_bytes=usage.total, free_bytes=usage.free, available_bytes=available,
                  store_bytes=used, generation_count=len(sizes) - len(pending),
                  active_bytes=sum(sizes[n] for n in live),
                  inactive_bytes=sum(sizes[n] for n in sizes.keys() - live - pending),
                  pending_bytes=sum(sizes[n] for n in pending))
    if details:
        result["generations"] = [
            dict(generation=n, bytes=size, pending=n in pending, publisher=n == publisher["version"],
                 channels=[name for name, number in active.items() if number == n])
            for n, size in sorted(sizes.items())]
    return result


class Budget:
    """Check each batch before copying, then recheck the completed candidate before commit."""

    def __init__(self, store, publisher):
        self.store = store
        self.policy = load(store) or DEFAULTS
        self.cap = self.policy["max_store_mib"] * MIB
        self.reserve = self.policy["min_free_mib"] * MIB
        self.used = sum(inventory(store, publisher)[0].values()) if self.cap else 0
        self.planned = 0

    def check(self, sizes):
        if not (self.cap or self.reserve):
            return
        sizes = list(sizes)
        self.planned += sum(sizes)
        self.check_cap(self.planned)
        if self.reserve:
            block = os.statvfs(self.store).f_frsize
            needed = sum((size + block - 1) // block * block for size in sizes)
            self.check_free(shutil.disk_usage(self.store).free, needed)

    def check_cap(self, size):
        if self.cap and self.used + size > self.cap:
            raise ValueError(f"release store limit exceeded: need {size} bytes, "
                             f"{max(0, self.cap - self.used)} bytes remaining")

    def check_free(self, free, needed):
        if free < self.reserve + needed:
            raise ValueError(f"release free-space reserve: need {needed} bytes plus {self.reserve} reserved, "
                             f"{free} bytes free")

    def finish(self, candidate, result):
        size = measure(candidate, self.store.stat().st_dev) if self.cap else 0
        self.check_cap(size)
        free = shutil.disk_usage(self.store).free
        self.check_free(free, 0)
        _, warnings = headroom(self.policy, free, self.used + size)
        if warnings:
            result["storage_warnings"] = warnings
