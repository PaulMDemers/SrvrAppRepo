#!/usr/bin/env python3
"""Exercise real guest networking, package verification and activation on a disposable disk."""
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import threading
import time

import repo
import mirror_tls

sys.path.insert(0, str(repo.OS / "tools"))
from exfat_test_image import ExfatFixture

PROFILE = """export PATH=/fat/bin:/bin
export HOME=/fat/home/repo-test
export SRVROS_DESKTOP_HOME=$HOME
export SRVROS_PROFILE_ID=12345678-1234-4234-8234-123456789abc
export XDG_CONFIG_HOME=$HOME/.config
export XDG_DATA_HOME=$HOME/.local/share
export XDG_CACHE_HOME=$HOME/.cache
"""


@contextmanager
def mirror(base):
    handler = partial(SimpleHTTPRequestHandler, directory=str(base / "public"))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        tls = mirror_tls.context(base / "private/tls")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield f"https://10.0.2.2:{server.server_port}"
        finally:
            server.shutdown()


def disk_image(base, origin):
    first = PROFILE + f"""mkdir -p $XDG_CONFIG_HOME $XDG_DATA_HOME $XDG_CACHE_HOME || exit 1
srvpkg trust /fat/repo/publisher.hex Reference || exit 1
if srvpkg update {origin} /fat/repo/root.json /fat/repo/other.pem; then exit 1; fi
srvpkg update {origin} /fat/repo/root.json /fat/repo/ca.pem || exit 1
srvpkg source || exit 1
srvpkg search Hello || exit 1
srvpkg download example.hello /fat/repo/hello.srvpkg || exit 1
srvpkg verify /fat/repo/hello.srvpkg || exit 1
srvpkg plan example.postcard || exit 1
srvpkg install --repo example.postcard || exit 1
srvpkg list || exit 1
srvapp run example.postcard -- --check || exit 1
if srvpkg remove example.hello; then exit 1; fi
srvpkg remove example.postcard || exit 1
srvapp run example.hello -- --check || exit 1
echo repository-install-ok
"""
    second = PROFILE + """srvpkg update || exit 1
srvpkg install --repo example.hello || exit 1
srvpkg list || exit 1
srvpkg rollback example.hello || exit 1
srvpkg list || exit 1
srvapp run example.hello -- --check || exit 1
echo repository-rollback-ok
"""
    image = ExfatFixture((repo.OS / "build/srvros.exfat").read_bytes())
    image.add_directory_files("repo", {
        "ca.pem": (base / "private/tls/ca.pem").read_bytes(),
        "other.pem": (base / "private/other/ca.pem").read_bytes(),
        "root.json": (base / "private/root.json").read_bytes(),
        "publisher.hex": (base / "private/publisher.hex").read_bytes(),
        "first.sh": first.encode(), "second.sh": second.encode(),
    })
    disk = base / "guest.exfat"
    disk.write_bytes(image.data)
    return disk


def exercise(base, origin):
    disk = disk_image(base, origin)
    accel = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
    cmd = ["qemu-system-x86_64", *accel, "-M", "q35", "-m", "512M",
           "-cdrom", str(repo.OS / "build/srvros-x86_64.iso"), "-boot", "d",
           "-drive", f"if=none,id=disk,file={disk},format=raw",
           "-device", "ich9-ahci,id=ahci", "-device", "ide-hd,drive=disk,bus=ahci.0",
           "-object", "rng-random,id=rng0,filename=/dev/urandom",
           "-device", "virtio-rng-pci,rng=rng0,disable-legacy=on",
           "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
           "-serial", "stdio", "-display", "none", "-monitor", "none", "-no-reboot"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as vm:
        def send(command, *markers, timeout=240):
            if command:
                vm.stdin.write(command.encode() + b"\n")
            output = bytearray()
            until = time.monotonic() + timeout
            while b"\nsrv> " not in output:
                if time.monotonic() >= until:
                    raise RuntimeError(f"timeout after {command!r}")
                if select.select([vm.stdout], [], [], 1)[0]:
                    data = vm.stdout.read(16384)
                    if not data:
                        raise RuntimeError("guest exited")
                    output.extend(data)
                    sys.stdout.buffer.write(data)
                    sys.stdout.flush()
            for marker in markers:
                if marker not in output:
                    raise RuntimeError(f"missing guest output {marker!r}")

        try:
            send("")
            send("run /fat/bin/sh -c dhcp", b"10.0.2.15")
            send("run /fat/bin/sh /fat/repo/first.sh", b"repository-install-ok", b"example.hello\t1.0.0-1",
                 b"TLS handshake or certificate verification failed", b"CA file SHA-256:",
                 b"Downloaded example.hello", b"Bundle resource: Hello from SrvrOS!", b"Root SHA-256:",
                 b"Install example.hello 1.0.0-1", b"Installed example.postcard 1.0.0-1",
                 b"Postcard from example.hello: Hello from SrvrOS!", b"exact package dependency")
            repo.publish(base, [repo.hello(base, 2)])
            send("run /fat/bin/sh /fat/repo/second.sh", b"repository-rollback-ok", b"example.hello\t1.0.0-2",
                 b"Activated example.hello 1.0.0-1", b"Bundle resource: Hello from SrvrOS!")
        finally:
            vm.terminate()
            try:
                vm.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vm.kill()
    print("PASS: verified HTTPS, CA rejection, dependency planning, Postcard installation, resource lookup, upgrade and rollback")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="srvr-repo-vm-") as tmp:
        base = Path(tmp)
        repo.initialize(base)
        mirror_tls.initialize(base / "private/tls")
        mirror_tls.initialize(base / "private/other")
        repo.publish(base, [repo.hello(base, 1), repo.build_app(base, "postcard", 1)])
        with mirror(base) as origin:
            exercise(base, origin)
