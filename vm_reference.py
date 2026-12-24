#!/usr/bin/env python3
"""Install from two independent development channels on one disposable guest."""
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading

import mirror_tls
import pack_tree
import reference
import release
import repo
from vm_smoke import ExfatFixture, PROFILE, boot, system_iso


def listener(base):
    handler = partial(SimpleHTTPRequestHandler, directory=str(base / "releases/development"))
    return ThreadingHTTPServer(("127.0.0.1", 0), handler)


def origin(server):
    return f"https://10.0.2.2:{server.server_port}"


@contextmanager
def serving(server, base):
    tls = mirror_tls.context(base / "private/tls")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def guest_disk(work, pins, url):
    image = ExfatFixture((repo.OS / "build/srvros.exfat").read_bytes())
    files = {name: (pins / name).read_bytes() for name in ("publisher.hex", "root.json", "ca.pem")}
    files["install.sh"] = (PROFILE + f"""mkdir -p $XDG_CONFIG_HOME $XDG_DATA_HOME $XDG_CACHE_HOME || exit 1
srvpkg trust /fat/repo/publisher.hex Reference || exit 1
srvpkg update {url} /fat/repo/root.json /fat/repo/ca.pem || exit 1
srvpkg install --repo org.srvrtools.units || exit 1
srvapp run org.srvrtools.units -- --convert 10 in cm || exit 1
echo profile-installed
""").encode()
    files["list.sh"] = (PROFILE + """srvpkg update || exit 1
srvpkg list || exit 1
echo profile-listed
""").encode()
    files["upgrade.sh"] = (PROFILE + """srvpkg update || exit 1
srvpkg install --repo org.srvrtools.units || exit 1
srvpkg list || exit 1
srvapp run org.srvrtools.units -- --convert 512 MiB GiB || exit 1
echo profile-upgraded
""").encode()
    image.add_directory_files("repo", files)
    disk = work / "reference.exfat"
    disk.write_bytes(image.data)
    return disk


def exercise(send, profile, system):
    ok = b"exited status=0"
    tool = "run /usr/bin/srvpkg system "
    run = "run /fat/bin/sh /fat/repo/"
    send("run /fat/bin/sh -c dhcp", b"10.0.2.15")
    send(tool + "update", b"System repository generation 1, root 1, 2 package(s).", ok)
    send(tool + "install --repo srvros.tree", b"Install srvros.tree 1.0.0-1", ok)
    send(run + "install.sh", b"Repository generation 1: 3 package(s).",
         b"Installed org.srvrtools.units 1.0.0-1", b"25.4 cm", b"profile-installed", ok)

    # Prepare both releases, then promote only the system channel.
    for base, package in [(profile, repo.build_app(profile, "units", 2)), (system, pack_tree.build(system, 2))]:
        repo.publish(base, [package], strict=True)
        release.release(base, base / "releases", "stage", minimum_hours=6)
    release.release(system, system / "releases", "promote", 2, "development")
    send(tool + "update", b"System repository generation 2, root 1", ok)
    send(tool + "upgrade", b"Replace srvros.tree 1.0.0-2", ok)
    send("run /usr/bin/tree --version", b"tree 1.0.0", ok)
    previous = send(run + "list.sh", b"Repository generation 1:", b"org.srvrtools.units\t1.0.0-1",
                    b"profile-listed", ok)
    if b"srvros.tree" in previous:
        raise RuntimeError("system package appeared in the profile list")

    # The served profile channel can renew the old selection even after
    # revision 2 is staged. The next promotion must clear the new floor.
    release.release(profile, profile / "releases", "renew", channel="development")
    send(run + "list.sh", b"Repository generation 3:", b"org.srvrtools.units\t1.0.0-1",
         b"profile-listed", ok)
    release.release(profile, profile / "releases", "promote", 2, "development")
    send(run + "upgrade.sh", b"Repository generation 4:", b"org.srvrtools.units\t1.0.0-2",
         b"0.5 GiB", b"profile-upgraded", ok)
    checked = send(tool + "check", b"Checked srvros.tree 1.0.0-2", ok)
    if b"org.srvrtools.units" in checked:
        raise RuntimeError("profile package appeared in the system store")


def main():
    with tempfile.TemporaryDirectory(prefix="srvr-reference-") as tmp:
        work = Path(tmp)
        root = work / "reference"
        profile, system = root / "profile", root / "system"
        with listener(profile) as apps, listener(system) as shared:
            reference.create(root, system_origin=origin(shared))
            pins = root / "client"
            disk = guest_disk(work, pins / "profile", origin(apps))
            iso = system_iso(work, None, live=True, source=pins / "system/srvpkg-system.conf",
                             client=pins / "system")
            with serving(apps, profile), serving(shared, system):
                boot(work, disk, iso, session=lambda send: exercise(send, profile, system))
    print("PASS: HTTPS channel renewal, independent promotion, upgrades and scope isolation")


if __name__ == "__main__":
    main()
