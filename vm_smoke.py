#!/usr/bin/env python3
"""Exercise real guest networking, package verification and activation on a disposable disk."""
import argparse
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import os
from pathlib import Path
import select
import signal
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

import repo
import publisher
import publisher_feed as feeds
import mirror_tls
import pack_tree

sys.path.insert(0, str(repo.OS / "tools"))
from exfat_test_image import ExfatFixture

DEPENDENCY_RECOVERY = ("new-dependency", "rollback-remove", "rollback-clean")
STANDALONE_UPDATES = ("missing", "remove", "clean", *DEPENDENCY_RECOVERY)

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


def system_iso(base, policy, live=False, source=None, power=False, omit_key=False, client=None):
    """Append a throwaway root only to a private copy of the boot archive."""
    build = repo.OS / "build"
    ca = client / "ca.pem" if client else base / "private/tls/ca.pem"
    archive = base / "initramfs.tar"
    bundle = "./etc/ssl/certs/ca-certificates.crt"
    with tarfile.open(build / "initramfs.tar") as src, tarfile.open(
            archive, "w", format=tarfile.USTAR_FORMAT) as dst:
        src.getmember(bundle)
        for member in src:
            data = src.extractfile(member) if member.isfile() else None
            if member.name == bundle:
                anchors = data.read() + ca.read_bytes()
                member.size = len(anchors)
                data = io.BytesIO(anchors)
            if policy and member.name == "./etc/ssl/ca-update.conf":
                continue
            if live and member.name in ("./etc/srvpkg-system.pub", "./etc/srvpkg-system.conf"):
                continue
            dst.addfile(member, data)
        if power:
            dst.add(build / "srvrapprepo/cut.elf", arcname="./cut")
        if live and not omit_key:
            key = client / "srvpkg-system.pub" if client else base / "private/publisher.hex"
            if not client and (base / "public" / feeds.NAME).exists():
                key = base / "public" / feeds.NAME
            key.chmod(0o644)
            dst.add(key, arcname="./etc/srvpkg-system.pub")
        if source:
            source.chmod(0o644)
            dst.add(source, arcname="./etc/srvpkg-system.conf")
        if policy:
            dst.add(policy, arcname="./etc/ssl/ca-update.conf")
    iso = base / "guest.iso"
    # This QEMU fixture boots the BIOS El Torito image only.
    boot = build / "iso_root/boot"
    subprocess.run(["xorriso", "-as", "mkisofs", "-R", "-o", iso,
                    "-b", "boot/limine/limine-bios-cd.bin", "-no-emul-boot",
                    "-boot-load-size", "4", "-boot-info-table", "-graft-points",
                    f"boot/limine={boot}/limine", f"boot/srvros.elf={boot}/srvros.elf",
                    f"boot/initramfs.tar={archive}"], check=True)
    return iso


def disk_image(base, origin, system, background, catalog):
    update = f"srvpkg update {origin} /fat/repo/root.json"
    if not system:
        update = f"if {update}; then exit 1; fi\n{update} /fat/repo/ca.pem"
    first = PROFILE + f"""mkdir -p $XDG_CONFIG_HOME $XDG_DATA_HOME $XDG_CACHE_HOME || exit 1
srvpkg trust /fat/repo/publisher.hex Reference || exit 1
if srvpkg update {origin} /fat/repo/root.json /fat/repo/other.pem; then exit 1; fi
export SSL_CERT_FILE=/fat/repo/other.pem
{update} || exit 1
srvpkg source || exit 1
srvpkg search Hello || exit 1
srvpkg download example.hello /fat/repo/hello.srvpkg || exit 1
srvpkg verify /fat/repo/hello.srvpkg || exit 1
srvpkg priority 750 || exit 1
srvpkg candidates example.postcard || exit 1
srvpkg --preferred plan example.postcard || exit 1
srvpkg cache example.postcard || exit 1
srvpkg plan --offline example.postcard || exit 1
srvpkg install --offline example.postcard || exit 1
srvpkg cache --clean || exit 1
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
    if not system:
        second = second.replace("srvpkg update", "srvpkg rotate-root 2 || exit 1\nsrvpkg source || exit 1\nsrvpkg update")
    if background:
        # The test policy lives only in the disposable boot archive. Generate
        # a paired system disk with the same service default as a policy build.
        source = base / "scheduled.exfat"
        subprocess.run(["make", "-C", repo.OS, f"EXFAT_IMAGE={source}", "CA_REFRESH_ENABLED=1",
                        source], check=True)
    else:
        source = repo.OS / "build/srvros.exfat"
    image = ExfatFixture(source.read_bytes())
    if catalog:
        setup = PROFILE + f"""mkdir -p $XDG_CONFIG_HOME/srvros $XDG_DATA_HOME $XDG_CACHE_HOME $HOME/Documents || exit 1
cp /fat/repo/profile.id $HOME/profile.id || exit 1
cp /fat/repo/portable.json $XDG_CONFIG_HOME/srvros/portable.json || exit 1
srvpkg update {origin} /fat/repo/root.json /fat/repo/ca.pem || exit 1
srvpkg auto-refresh enable || exit 1
"""
        if catalog in ("updates", "dependencies", "rollback", "crash", "coordinated", "resume"):
            setup += """srvpkg trust /fat/repo/publisher.hex Reference || exit 1
srvpkg install --repo example.hello || exit 1
srvpkg auto-update enable example.hello || exit 1
"""
        if catalog in ("crash", "resume"):
            setup += "srvpkg auto-rollback enable --on-crash || exit 1\nsrvpkg auto-clean enable || exit 1\n"
        if catalog == "coordinated":
            setup += "srvpkg auto-rollback enable --coordinated --on-crash || exit 1\nsrvpkg auto-clean enable || exit 1\n"
        if catalog == "rollback":
            setup += "srvpkg auto-rollback enable || exit 1\nsrvpkg auto-clean enable || exit 1\n"
        if catalog in ("dependencies", "coordinated"):
            setup += """srvpkg install --repo example.postcard || exit 1
srvpkg auto-update enable example.postcard || exit 1
"""
        if catalog in STANDALONE_UPDATES:
            setup += """srvpkg trust /fat/repo/publisher.hex Reference || exit 1
srvpkg install --repo example.postcard || exit 1
srvapp run example.postcard -- --check || exit 1
srvpkg list || exit 1
srvpkg auto-update enable example.postcard --install-missing || exit 1
"""
        if catalog in DEPENDENCY_RECOVERY:
            setup += "srvpkg auto-rollback enable --coordinated --on-crash || exit 1\n"
            if catalog != "rollback-remove":
                setup += "srvpkg auto-clean enable || exit 1\n"
        if catalog in ("remove", "clean", "rollback-remove", "rollback-clean"):
            setup += "srvpkg auto-remove enable || exit 1\n"
        if catalog == "clean":
            # Simulate a stage abandoned before its active marker was published.
            setup += """mkdir -p $XDG_DATA_HOME/srvros/apps/example.postcard/p-1-1.app || exit 1
srvpkg auto-clean plan || exit 1
srvpkg auto-clean enable || exit 1
"""
        if catalog == "system-browser":
            setup = setup.split("srvpkg update ", 1)[0] + "srvpkg system update || exit 1\n"
        if catalog == "units":
            setup = setup.replace("srvpkg auto-refresh enable", "srvpkg trust /fat/repo/publisher.hex Reference")
            setup += """srvpkg install --repo org.srvrtools.units || exit 1
srvapp run org.srvrtools.units -- --convert 32 F C || exit 1
srvapp run org.srvrtools.units -- --convert 2.5 mi km || exit 1
"""
        if catalog == "browser":
            setup = setup.replace("srvpkg auto-refresh enable", "srvpkg trust /fat/repo/publisher.hex Reference")
            setup += f"srvpkg --source extras update {origin} /fat/repo/root.json /fat/repo/ca.pem || exit 1\n"
        if catalog == "refresh":
            setup = setup.replace("srvpkg ", "srvpkg --source extras ")
        setup += "echo catalog-ready\n"
        verify = PROFILE + """srvpkg source || exit 1
srvpkg search hello || exit 1
srvpkg list || exit 1
"""
        if catalog == "refresh":
            verify = verify.replace("srvpkg source", "srvpkg sources").replace("srvpkg search", "srvpkg search --all")
        if catalog in ("crash", "resume"):
            verify += """if srvapp run example.hello -- --ordinary; then exit 1; fi
srvpkg auto-update status example.hello || exit 1
if srvapp run example.hello; then exit 1; fi
"""
        if catalog == "rollback":
            # Damage only the freshly upgraded entry in the disposable profile.
            verify += """app=$XDG_DATA_HOME/srvros/apps/example.hello
generation=$(head -n 1 $app/active)
rm $app/$generation/Contents/bin/hello || exit 1
if srvapp run example.hello -- --check; then exit 1; fi
"""
        if catalog in ("rollback", "crash", "resume"):
            verify += """srvpkg list || exit 1
srvpkg auto-update status example.hello || exit 1
srvapp run example.hello -- --check || exit 1
srvpkg auto-clean plan || exit 1
"""
        if catalog == "updates":
            verify += """srvapp run example.hello -- --check || exit 1
srvpkg rollback example.hello || exit 1
srvpkg auto-update status example.hello || exit 1
"""
        if catalog == "coordinated":
            verify += """if srvapp run example.hello; then exit 1; fi
srvpkg list || exit 1
srvpkg auto-update status example.hello || exit 1
srvpkg auto-update status example.postcard || exit 1
srvapp run example.postcard -- --check || exit 1
srvpkg auto-clean plan || exit 1
"""
        if catalog in DEPENDENCY_RECOVERY:
            verify += """if srvapp run example.postcard; then exit 1; fi
echo after-recovery
srvpkg auto-clean plan || exit 1
srvpkg list || exit 1
srvpkg auto-update status example.postcard || exit 1
"""
            if catalog != "new-dependency":
                verify += "srvpkg auto-remove plan || exit 1\n"
            else:
                verify += "srvpkg auto-remove enable || exit 1\nsrvpkg auto-remove check || exit 1\n"
            verify += "srvapp run example.postcard -- --check || exit 1\n"
        if catalog == "dependencies":
            verify += """srvpkg check || exit 1
srvpkg show example.postcard || exit 1
srvpkg why example.hello || exit 1
srvapp run example.postcard -- --check || exit 1
if srvpkg rollback example.hello; then exit 1; fi
srvpkg rollback --group example.hello example.postcard || exit 1
srvpkg auto-update status example.hello || exit 1
srvpkg auto-update status example.postcard || exit 1
srvpkg list || exit 1
srvpkg list --upgradable || exit 1
srvpkg upgrade --plan example.postcard example.hello || exit 1
srvpkg upgrade --group example.postcard example.hello || exit 1
srvpkg check || exit 1
srvpkg auto-update status example.hello || exit 1
srvpkg rollback --group example.hello example.postcard || exit 1
"""
        if catalog == "remove":
            verify += """srvpkg mark manual example.hello || exit 1
srvpkg mark auto example.hello || exit 1
srvpkg hold example.hello || exit 1
srvpkg auto-update plan example.hello || exit 1
"""
        if catalog in ("missing", "remove", "clean"):
            verify += """srvapp run example.postcard -- --check || exit 1
srvpkg auto-update status example.hello || exit 1
if srvpkg remove example.hello; then exit 1; fi
srvpkg rollback example.postcard || exit 1
srvapp run example.postcard -- --check || exit 1
"""
            if catalog == "remove":
                verify += """srvpkg auto-remove check || exit 1
srvpkg remove example.postcard || exit 1
srvpkg show example.hello || exit 1
srvpkg unhold example.hello || exit 1
srvpkg auto-remove check || exit 1
srvpkg list || exit 1
"""
            elif catalog == "clean":
                verify += """srvpkg auto-remove check || exit 1
srvpkg remove example.postcard || exit 1
srvpkg list || exit 1
"""
            else:
                verify += "srvpkg remove example.hello || exit 1\n"
        if catalog == "clean":
            verify += "srvpkg auto-clean plan || exit 1\n"
        extra = {}
        if catalog == "resume":
            verify += """srvpkg auto-update check || exit 1
srvpkg auto-update status example.hello || exit 1
"""
            extra["resume.sh"] = (PROFILE + """srvpkg auto-update plan example.hello || exit 1
srvpkg auto-refresh check || exit 1
srvpkg auto-update plan || exit 1
srvpkg auto-update check || exit 1
srvpkg list || exit 1
srvpkg auto-update status example.hello || exit 1
srvapp run example.hello -- --check || exit 1
srvpkg history example.hello || exit 1
srvpkg auto-refresh disable || exit 1
echo resume-ok
""").encode()
        elif catalog == "refresh":
            verify += "srvpkg --source extras auto-refresh disable || exit 1\n"
        else:
            verify += "srvpkg auto-refresh disable || exit 1\n"
        verify += "echo catalog-ok\n"
        if catalog == "system-browser":
            verify = PROFILE + """srvpkg system check || exit 1
srvpkg list || exit 1
srvapp run example.system-hello -- --check || exit 1
echo system-browser-ok
"""
        if catalog == "units":
            verify = PROFILE + """srvpkg remove org.srvrtools.units || exit 1
srvpkg list || exit 1
echo units-removed
"""
        if catalog == "browser":
            verify = PROFILE + """srvpkg list || exit 1
srvapp run example.hello -- --check || exit 1
echo browser-launch-ok
"""
        image.add_directory_files("repo", {
            "publisher.hex": (base / "private/publisher.hex").read_bytes(),
            "profile.id": b"srvros-profile-v1\n12345678-1234-4234-8234-123456789abc\n",
            "portable.json": b'{"text_size":16,"clock_flags":3,"wallpaper":0,"theme_accent":0,"glass_level":1,"theme_style":0}',
            "ca.pem": (base / "private/tls/ca.pem").read_bytes(),
            "root.json": (base / "private/root.json").read_bytes(),
            "first.sh": setup.encode(), "second.sh": verify.encode(), **extra,
        })
    elif background:
        image.add_directory_files("repo", {
            "disable.sh": b"service ca-refresh check-config\nservice disable ca-refresh\n",
        })
    else:
        pins = {}
        if not system and "delegated" not in repo.read_catalog(base / "private"):
            rotated = publisher.change(base, "rotate")
            revoked = repo.Policy(rotated.data + b"revoke example.hello 1.0.0 1\n", "profile")
            pins = {"rotate.pin": rotated.data, "revoke.pin": revoked.data}
            second = second.replace("srvpkg install --repo", f"""srvpkg publisher-policy /fat/repo/rotate.pin {rotated.digest} || exit 1
srvpkg install --repo""")
            second = second.replace("echo repository-rollback-ok", f"""srvpkg publisher-policy /fat/repo/revoke.pin {revoked.digest} || exit 1
if srvpkg verify /fat/repo/hello.srvpkg; then exit 1; fi
if srvapp run example.hello -- --check; then exit 1; fi
echo repository-rollback-ok""")
        image.add_directory_files("repo", {
            **pins,
            **({} if system else {"ca.pem": (base / "private/tls/ca.pem").read_bytes()}),
            "other.pem": (base / "private/other/ca.pem").read_bytes(),
            "root.json": (base / "private/root.json").read_bytes(),
            "publisher.hex": (base / "private/publisher.hex").read_bytes(),
            "first.sh": first.encode(), "second.sh": second.encode(),
        })
    disk = base / "guest.exfat"
    disk.write_bytes(image.data)
    return disk


def wait_for_log(send, path, marker):
    until = time.monotonic() + 90
    while time.monotonic() < until:
        output = send("run /fat/bin/cat /fat/var/log/" + path)
        if marker in output:
            return output
        time.sleep(2)
    raise RuntimeError(f"missing service log {marker!r}")


def scheduled_refresh(timestamp, original, send):
    wait_for_log(send, "ca-refresh.log", b"Retrying in 15 seconds.")
    repo.replace(timestamp, original)
    log = wait_for_log(send, "ca-refresh.log", b"Next check in 21600 seconds.")
    if log.count(b"Activated system CA generation 1.") != 1:
        raise RuntimeError("expected exactly one scheduled activation")
    send("run /fat/bin/sh /fat/repo/disable.sh", b"ca-refresh config ok", b"ca-refresh disabled")
    wait_for_log(send, "svscan.log", b"ca-refresh disabled stop")
    print("PASS: supervised CA retry, activation, six-hour schedule and disable without a profile")


def desktop_session(base, send, catalog):
    """Drive native applications with desktop search and keyboard focus."""
    from desktop_foundation_smoke import QMP

    system, units = catalog == "system-browser", catalog == "units"
    expected = [b"Installed org.srvrtools.units", b"0 C", b"4.02336 km"] if units else []
    send("run /fat/bin/sh /fat/repo/first.sh", b"catalog-ready", b"exited status=0", *expected)
    qmp = QMP(base / "qmp.sock")

    def shortcut(keys):
        qmp.call("human-monitor-command", {"command-line": f"sendkey {keys}"})
        time.sleep(.3)

    def type_text(text):
        for char in text:
            qmp.key("spc" if char == " " else char)

    def shot(name):
        time.sleep(.5)
        path = repo.HERE / f"build/packages-{name}.ppm"
        path.parent.mkdir(parents=True, exist_ok=True)
        qmp.call("screendump", {"filename": str(path)})

    def steps():
        yield b"deskd: commit"
        time.sleep(.8)
        shortcut("meta_l-spc")
        yield b"launcher opened"
        if units:
            type_text("units")
            qmp.key("ret")
            yield b"size=520x240"
            time.sleep(.6)
            shortcut("ctrl-a")
            type_text("32")
            qmp.key("tab")
            qmp.key("ret")
            shot("units")
            close()
            return
        type_text("packages")
        qmp.key("ret")
        if system:
            yield b"browser system available"
            time.sleep(.6)
            qmp.key("tab", shift=True)
            qmp.key("ret")
            yield b"browser ready source=system generation=1 updates=0"
            shot("system")
            type_text("hello")
            qmp.key("ret")
            yield b"browser reviewed example.system-hello packages=1"
            shot("system-review")
            qmp.key("esc")
            time.sleep(.4)
            qmp.key("ret")
            yield b"browser reviewed example.system-hello packages=1"
            qmp.key("tab")
            qmp.key("ret")
            yield b"browser applied source=system generation=1 updates=0"
            repo.publish(base, [repo.hello(base, 2)])
            qmp.key("f5")
            yield b"browser ready source=system generation=2 updates=1"
            qmp.key("ret")
            yield b"browser reviewed example.system-hello packages=1"
            qmp.key("tab")
            qmp.key("ret")
            yield b"browser applied source=system generation=2 updates=0"
            close()
            return
        yield b"browser ready source=default generation=1 updates=0"
        shot("catalog")
        for name in ("extras", "default"):
            time.sleep(.4)
            qmp.key("tab", shift=True)
            qmp.key("ret")
            yield f"browser ready source={name} generation=1 updates=0".encode()
        time.sleep(.4)
        type_text("postcard")
        qmp.key("ret")
        yield b"browser reviewed example.postcard packages=2"
        shot("dependencies")
        qmp.key("esc")
        time.sleep(.3)
        shortcut("ctrl-a")
        type_text("hello")
        qmp.key("ret")
        yield b"browser reviewed example.hello packages=1"
        time.sleep(.4)
        qmp.key("tab")
        qmp.key("ret")
        yield b"browser applied source=default generation=1 updates=0"
        repo.publish(base, [repo.hello(base, 2), repo.build_app(base, "postcard", 2, hello_revision=2)])
        qmp.key("f5")
        yield b"browser ready source=default generation=2 updates=1"
        time.sleep(.4)
        shortcut("ctrl-a")
        qmp.key("backspace")
        for _ in range(3):
            qmp.key("tab", shift=True)
        qmp.key("ret")
        yield b"browser filter updates=1 visible=1"
        shot("updates")
        qmp.key("ret")
        yield b"browser reviewed example.hello packages=1"
        shot("review")
        qmp.key("tab")
        qmp.key("ret")
        yield b"browser applied source=default generation=2 updates=0"
        close()

    def close():
        time.sleep(.5)
        qmp.key("esc")
        time.sleep(.6)
        for key in ("f10", "end", "ret"):
            shortcut(key)

    actions = steps()
    waiting, offset, started = next(actions), 0, time.monotonic()

    def drive(output):
        nonlocal waiting, offset, started
        if not waiting:
            return
        if b"srvpkg: browser error" in output[offset:] or time.monotonic() - started > 95:
            shot("failure")
            raise RuntimeError(f"Packages desktop stopped before {waiting!r}")
        if waiting in output[offset:]:
            offset = len(output)
            waiting = next(actions, None)
            started = time.monotonic()

    try:
        send("run /fat/bin/deskd --profile=/fat/home/repo-test --apps-trace --scale=1",
             b"size=520x240" if units else b"browser applied source=system generation=2 updates=0" if system
             else b"browser applied source=default generation=2 updates=0", b"session: phase=empty",
             drive=drive, timeout=360)
    finally:
        qmp.stream.close()
        qmp.sock.close()
    if units:
        send("run /fat/bin/sh /fat/repo/second.sh", b"No installed profile packages.",
             b"units-removed", b"exited status=0")
        print("PASS: install Units over HTTPS, run conversions, launch from desktop and remove")
        return
    if system:
        send("run /fat/bin/sh /fat/repo/second.sh", b"Checked example.system-hello 1.0.0-2",
             b"No installed profile packages.", b"Bundle resource: Hello from SrvrOS!", b"system-browser-ok")
        print("PASS: system Packages review, cancel, install, upgrade and profile isolation")
        return
    send("run /fat/bin/sh /fat/repo/second.sh", b"example.hello\t1.0.0-2",
         b"Bundle resource: Hello from SrvrOS!", b"browser-launch-ok")
    print("PASS: desktop Packages search, dependency review, cancellation, install, refresh, update and launch")


def catalog_refresh(base, send, catalog):
    from desktop_foundation_smoke import QMP

    initial = send("run /fat/bin/sh /fat/repo/first.sh", b"catalog-ready", b"Automatic catalog refresh enabled.")
    if catalog in STANDALONE_UPDATES and (b"example.hello\t" in initial or b"Postcard from bundle:" not in initial):
        raise RuntimeError("expected standalone Postcard without Hello")
    if catalog == "clean" and b"Would remove 1 generation(s)" not in initial:
        raise RuntimeError("preview missed interrupted install")
    if catalog in ("crash", "coordinated", "resume"):
        executable = repo.OS / "build/srvrapprepo/crash.elf"
        packages = [repo.build_app(base, "hello", 2, executable=executable)]
    else:
        packages = [repo.hello(base, 2)]
    if catalog in ("dependencies", "missing", "remove", "clean", "coordinated"):
        packages.append(repo.build_app(base, "postcard", 2, hello_revision=2,
                                       hello_before=4 if catalog == "dependencies" else None))
    if catalog in DEPENDENCY_RECOVERY:
        packages.append(repo.build_app(base, "postcard", 2, hello_revision=2,
                                       executable=repo.OS / "build/srvrapprepo/crash.elf"))
    repo.publish(base, packages)
    qmp = QMP(base / "qmp.sock")
    try:
        login = send("run /fat/bin/deskd --profile=/fat/home/repo-test --apps-trace --scale=1",
                     b"deskd: catalog worker result=", b"catalog verified.", b"session: phase=empty",
                     desktop=qmp, timeout=90)
    finally:
        qmp.stream.close()
        qmp.sock.close()
    if catalog in ("missing", "remove", "clean"):
        outcome = ((b"No unused dependencies.", b"Removed unused dependency example.hello.",
                    b"No installed profile packages.") if catalog in ("remove", "clean") else (b"Removed example.hello",))
        if catalog == "remove":
            outcome += (b"Marked example.hello manual.", b"Marked example.hello automatic.",
                        b"1.0.0-2\tno\tHeld", b"Dependency mark: automatic", b"Unheld example.hello.")
        if catalog == "clean":
            if b"Removed 1 generation(s)" not in login:
                raise RuntimeError("desktop did not clean interrupted install")
            outcome += (b"Removed 3 generation(s)", b"Would remove 0 generation(s)")
        send("run /fat/bin/sh /fat/repo/second.sh", b"Generation: 2", b"example.hello\t1.0.0-2",
             b"example.postcard\t1.0.0-2", b"Postcard from example.hello: Hello from SrvrOS!",
             b"Automatic updates for example.hello disabled.", b"exact package dependency",
             b"Activated example.postcard 1.0.0-1", b"Postcard from bundle: Greetings from Postcard!",
             *outcome, b"catalog-ok")
        if catalog == "clean":
            print("PASS: desktop reclaimed staging, preserved rollback and cleaned removed packages")
            return
        if catalog == "remove":
            print("PASS: rollback protected Hello until the last dependent was removed")
            return
        print("PASS: desktop installed missing Hello with Postcard and rollback restored standalone mode")
        return
    suspended_hello = b"Automatic updates for example.hello suspended until a release newer than 1.0.0-2."
    suspended_postcard = b"Automatic updates for example.postcard suspended until a release newer than 1.0.0-2."
    if catalog in DEPENDENCY_RECOVERY:
        automatic = catalog != "new-dependency"
        cleanup = b"Would remove 2 generation(s)" if catalog == "rollback-remove" else b"Would remove 0 generation(s)"
        outcome = b"No unused dependencies." if automatic else b"Removed unused dependency example.hello."
        output = send("run /fat/bin/sh /fat/repo/second.sh", b"example.hello\t1.0.0-2", b"example.postcard\t1.0.0-2",
                      b"Test release started", b"restored previous release of example.postcard after crash",
                      b"after-recovery", b"example.postcard\t1.0.0-1", suspended_postcard,
                      outcome, b"Postcard from bundle: Greetings from Postcard!", cleanup, b"catalog-ok")
        remaining = output.split(b"after-recovery", 1)[1]
        if (b"example.hello\t" in remaining) == automatic:
            raise RuntimeError("unexpected Hello activation after rollback")
        print("PASS: Postcard recovered and removal and cleanup followed their separate settings")
        return
    if catalog == "coordinated":
        send("run /fat/bin/sh /fat/repo/second.sh", b"example.hello\t1.0.0-2", b"example.postcard\t1.0.0-2",
             b"Test release started", b"restored previous release of example.hello after crash",
             b"example.hello\t1.0.0-1", b"example.postcard\t1.0.0-1",
             suspended_hello, suspended_postcard,
             b"Postcard from example.hello: Hello from SrvrOS!", b"Would remove 0 generation(s)", b"catalog-ok")
        print("PASS: Hello crash restored both pinned packages and retired both failed generations")
        return
    if catalog == "dependencies":
        send("run /fat/bin/sh /fat/repo/second.sh", b"Generation: 2", b"example.hello\t1.0.0-2",
             b"example.postcard\t1.0.0-2", b"Postcard from example.hello: Hello from SrvrOS!",
             b"Checked 2 package(s) and 1 active dependency pin(s)", b"Requires: example.hello >=1.0.0-2 <1.0.0-4",
             b"Rollback example.postcard 1.0.0-1 requires example.hello 1.0.0-1",
             b"example.hello\t1.0.0-1\t1.0.0-2\tCandidate", b"Would upgrade example.hello 1.0.0-2.",
             b"Upgraded example.postcard 1.0.0-2.",
             b"Upgraded example.hello 1.0.0-2.",
             b"exact package dependency", b"example.hello\t1.0.0-1", b"example.postcard\t1.0.0-1",
             b"Automatic updates for example.hello disabled.",
             b"Automatic updates for example.postcard disabled.", b"catalog-ok")
        print("PASS: desktop upgraded Hello and Postcard together and group rollback restored both")
        return
    if catalog in ("crash", "resume"):
        output = send("run /fat/bin/sh /fat/repo/second.sh", b"example.hello\t1.0.0-2",
                      b"Test release returning 134", b"Automatic updates for example.hello enabled.",
                      b"Test release started", b"restored previous release of example.hello after crash",
                      b"example.hello\t1.0.0-1", suspended_hello,
                      b"Bundle resource: Hello from SrvrOS!", b"Would remove 0 generation(s)", b"catalog-ok")
        if catalog == "resume":
            if output.count(suspended_hello) != 2:
                raise RuntimeError("the rejected release did not stay suspended")
            repo.publish(base, [repo.hello(base, 3)])
            send("run /fat/bin/sh /fat/repo/resume.sh", b"Suspended until newer than 1.0.0-2",
                 b"example.hello\t1.0.0-1\t1.0.0-3\tno\tResume", b"Updated example.hello 1.0.0-3.",
                 b"example.hello\t1.0.0-3", b"Automatic updates for example.hello enabled.",
                 b"Bundle resource: Hello from SrvrOS!", b"failed\tlaunch\texample.hello\t1.0.0-2",
                 b"ok\tauto-rollback\texample.hello\t1.0.0-1", b"ok\tsuspend\texample.hello\t1.0.0-2",
                 b"ok\tresume\texample.hello\t1.0.0-3", b"resume-ok")
            print("PASS: Hello skipped the rejected release after cleanup and resumed at revision 3")
            return
        print("PASS: ordinary exit retained the upgrade, SIGABRT restored Hello and suspended updates")
        return
    if catalog == "rollback":
        send("run /fat/bin/sh /fat/repo/second.sh", b"example.hello\t1.0.0-2",
             b"restored previous release of example.hello", b"example.hello\t1.0.0-1",
             suspended_hello, b"Bundle resource: Hello from SrvrOS!",
             b"Would remove 0 generation(s)", b"catalog-ok")
        print("PASS: failed launch restored Hello, suspended updates and allowed cleanup")
        return
    if catalog == "updates":
        send("run /fat/bin/sh /fat/repo/second.sh", b"Generation: 2", b"example.hello\t1.0.0-2",
             b"Bundle resource: Hello from SrvrOS!", b"Activated example.hello 1.0.0-1",
             b"Automatic updates for example.hello disabled.", b"catalog-ok")
        print("PASS: desktop automatically upgraded Hello and manual rollback disabled updates")
        return
    send("run /fat/bin/sh /fat/repo/second.sh", b"Generation: 2", b"1.0.0-2",
         b"No installed profile packages.", b"catalog-ok")
    print("PASS: profile login refreshed only the catalog and logout retired the worker")


def system_package_disk(base, origin):
    # Use a private host trust fixture and a new image. Neither the live store
    # nor the ordinary development disk participates in this test.
    key = base / "private/publisher.pub"
    store = base / "store"
    disk = base / "system.exfat"
    client = [sys.executable, repo.HERE / "system_install.py", origin.replace("10.0.2.2", "127.0.0.1"),
              "--root", base / "private/root.json", "--system-key", key, "--store", store, "example.system-hello"]
    client.extend(["--ca", base / "private/tls/ca.pem"])
    subprocess.run(client, check=True)
    repo.publish(base, [repo.hello(base, 2)])
    subprocess.run(client, check=True)
    restored = repo.system_tool(store, key, "rollback")
    if "example.system-hello\t1.0.0-1" not in restored:
        raise RuntimeError("system package rollback did not restore the first release")
    build = repo.OS / "build/userspace"
    subprocess.run([sys.executable, repo.OS / "tools/mk_exfat_image.py", disk,
                    f"--system-store={store}", f"--system-key={key}",
                    *(f"{name}={build}/{name}.elf" for name in ("cat", "mkdir", "sh", "srvapp", "srvpkg"))],
                   check=True)
    image = ExfatFixture(disk.read_bytes())
    scripts = {}
    for index in (1, 2):
        setup = PROFILE.replace("repo-test", f"system-profile-{index}").replace("12345678-", f"{index}2345678-")
        scripts[f"profile{index}.sh"] = (setup + """mkdir -p $XDG_CONFIG_HOME $XDG_DATA_HOME $XDG_CACHE_HOME || exit 1
srvpkg list || exit 1
if srvpkg remove example.system-hello; then exit 1; fi
srvapp run example.system-hello -- --check || exit 1
echo system-profile-ok
""").encode()
    image.add_directory_files("repo", scripts)
    disk.write_bytes(image.data)
    return disk


def exercise(base, origin, system, automatic, background, catalog, addons=False):
    policy = None
    if automatic:
        repo.initialize_keys(base / "private/ca", repo.ROLES)
        repo.ca_publish(base, base / "private/tls/ca.pem")
        policy = repo.ca_config(base, origin)
    disk = system_package_disk(base, origin) if addons else disk_image(base, origin, system, background, catalog)
    iso = system_iso(base, policy) if system else repo.OS / "build/srvros-x86_64.iso"
    boot(base, disk, iso, system, automatic, background, catalog, addons)


def live_system(base, power=False):
    image = ExfatFixture((repo.OS / "build/srvros.exfat").read_bytes())
    image.add_directory_files("repo", {
        "first.srvpkg": repo.hello(base, 1).read_bytes(),
        "second.srvpkg": repo.hello(base, 2).read_bytes(),
    })
    disk = base / "live.exfat"
    disk.write_bytes(image.data)
    iso = system_iso(base, None, live=True, power=power)
    if power:
        iso = iso.rename(base / "pinned.iso")
        boot(base, disk, iso, live="cut-staged")
        # A failed recovery must leave the journal for the next trusted boot.
        unpinned = system_iso(base, None, live=True, omit_key=True)
        boot(base, disk, unpinned, live="blocked")
        boot(base, disk, iso, live="cut-before")
        boot(base, disk, iso, live="cut-after")
        boot(base, disk, iso, live="confirm")
        print("PASS: forced QEMU power cuts during staging and on both sides of live catalog commit")
        return
    for phase in ("install", "restore"):
        boot(base, disk, iso, live=phase)
    print("PASS: live system installation, upgrade, reboot, rollback, launch and removal")


def live_repository(base, origin, automatic=False, tree=False):
    repo.publish(base, [pack_tree.build(base) if tree else repo.hello(base, 1)])
    source = repo.system_config(base, origin)
    if automatic:
        feeds.manage(base, origin=origin)
    iso = system_iso(base, None, live=True, source=source)
    disk = base / "remote.exfat"
    if automatic:
        image = ExfatFixture((repo.OS / "build/srvros.exfat").read_bytes())
        image.add_directory_files("repo", {
            "enable.sh": b"service system-update check-config && service enable system-update\n",
            "disable.sh": b"service disable system-update\n",
        })
        disk.write_bytes(image.data)
        boot(base, disk, iso, live="automatic")
        print("PASS: supervised system upgrade, opt-in, preview, rollback, signed rotation and emergency repair")
        return
    shutil.copyfile(repo.OS / "build/srvros.exfat", disk)
    if tree:
        boot(base, disk, iso, live="tree")
        print("PASS: HTTPS system install, execute and remove the native tree command")
        return
    boot(base, disk, iso, live="remote")
    print("PASS: live HTTPS system catalog, plan, install, signing root rotation, upgrade and rollback")


def live_commands(base, send, phase, startup):
    tool = "run /usr/bin/srvpkg system "
    ok = b"exited status=0"
    if phase == "blocked":
        if b"init: services stopped" not in startup or b"init: startup complete" in startup:
            raise RuntimeError("untrusted boot did not hold startup services")
        send(tool + "recover", b"no valid system publisher key", b"exited status=1")
        return
    if phase in ("cut-staged", "cut-before", "cut-after", "confirm"):
        if phase == "cut-staged":
            send(tool + "install /fat/repo/first.srvpkg", b"generation 1.", ok)
        else:
            recovered = startup.find(b"init: system package recovery complete")
            if recovered < 0 or startup.find(b"init: startup complete") < recovered or b"init: readiness=ready" not in startup:
                raise RuntimeError("package recovery did not precede service startup")
            committed = phase == "confirm"
            send(tool + "recover", b"No pending system change.", ok)
            send(tool + "check", b"Checked example.system-hello 1.0.0-2" if committed
                 else b"Checked example.system-hello 1.0.0-1", ok)
            send("run /usr/bin/cat /usr/share/system-hello/version",
                 b"System Hello revision 2" if committed else b"System Hello revision 1", ok)
            send("run /usr/bin/srvapp run example.system-hello -- --check", b"Bundle resource: Hello from SrvrOS!", ok)
            if committed:
                send(tool + "install /fat/repo/first.srvpkg", b"downgrade", b"exited status=1")
                send(tool + "rollback", b"generation 3.", ok)
                return
        send(f"run /cut {phase[4:]} system install /fat/repo/second.srvpkg", cut=True)
    elif phase in ("remote", "automatic", "tree"):
        send("run /fat/bin/sh -c dhcp", b"10.0.2.15")
        send(tool + "update", b"System repository generation 1, root 1", ok)
        if phase == "tree":
            send(tool + "plan --repo srvros.tree", b"Install srvros.tree", ok)
            send(tool + "install --repo srvros.tree", b"generation 1.", ok)
            send(tool + "check", b"Checked srvros.tree 1.0.0-1", ok)
            send("run /usr/bin/tree --version", b"tree 1.0.0", ok)
            send("run /usr/bin/tree -L 1 /usr/bin", b"-- tree", b"directories", ok)
            send(tool + "remove srvros.tree", b"generation 2.", ok)
            return
        send(tool + "search Hello", b"example.system-hello\t1.0.0-1", ok)
        send(tool + "plan --repo example.system-hello", b"Install example.system-hello", ok)
        send(tool + "install --repo example.system-hello", b"generation 1.", ok)
        if phase == "automatic":
            auto = tool + "auto-update "
            send(auto + "status", b"Automatic system updates: disabled.", ok)
            send(auto + "check", b"Automatic system updates are disabled.", b"exited status=1")
            send(auto + "refresh-only", b"Automatic system updates: refresh only.", ok)
            publisher.change(base, "rotate")
            repo.publish(base, [repo.hello(base, 2)])
            send(auto + "check", b"System repository generation 2", ok)
            send(tool + "check", b"Checked example.system-hello 1.0.0-1", ok)
            send(auto + "enable", b"Automatic system updates: installed packages.", ok)
            send(tool + "hold example.system-hello", b"Held example.system-hello.", ok)
            send(auto + "plan", b"Held example.system-hello 1.0.0-1", ok)
            send(tool + "unhold example.system-hello", b"Unheld example.system-hello.", ok)
            send(auto + "plan", b"Replace example.system-hello 1.0.0-2", ok)
            send("run /fat/bin/sh /fat/repo/enable.sh", b"system-update enabled", ok)
            log = wait_for_log(send, "system-update.log", b"Next check in 21600 seconds.")
            if log.count(b"Activated live system generation 2.") != 1:
                raise RuntimeError("expected one supervised system upgrade")
            send(tool + "check", b"Checked example.system-hello 1.0.0-2", ok)
            send(tool + "rollback", b"generation 3.", ok)
            send(auto + "status", b"Automatic system updates: disabled.", ok)
            send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 1", ok)
            send("run /fat/bin/sh /fat/repo/disable.sh", b"system-update disabled", ok)
            wait_for_log(send, "svscan.log", b"system-update disabled stop")
            # A policy-only decision after rollback must repair the package
            # on the next authorized check, then forbid a second rollback.
            send(auto + "enable", b"Automatic system updates: installed packages.", ok)
            publisher.change(base, "revoke", release=("example.system-hello", "1.0.0", 1))
            send(auto + "check", b"Activated live system generation 4.", ok)
            send(tool + "check", b"Checked example.system-hello 1.0.0-2", ok)
            send(tool + "rollback", b"Revoked system package.", b"exited status=1")
            return
        repo.publish(base, [], rotate=True)
        repo.publish(base, [repo.hello(base, 2)])
        send(tool + "rotate-root 2", b"System repository generation 3, root 2", ok)
        send(tool + "upgrade --plan", b"Replace example.system-hello 1.0.0-2", ok)
        send(tool + "upgrade", b"generation 2.", ok)
        send(tool + "check", b"Checked example.system-hello 1.0.0-2", ok)
        send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 2", ok)
        send(tool + "rollback", b"generation 3.", ok)
        send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 1", ok)
        send("run /usr/bin/srvapp run example.system-hello -- --check", b"Bundle resource: Hello from SrvrOS!", ok)
    elif phase == "install":
        send(tool + "verify /fat/repo/first.srvpkg", b"Verified example.system-hello", ok)
        send(tool + "plan /fat/repo/first.srvpkg", b"Install example.system-hello", ok)
        send(tool + "install /fat/repo/first.srvpkg", b"generation 1.", ok)
        send(tool + "install /fat/repo/second.srvpkg", b"generation 2.", ok)
        send(tool + "install /fat/repo/first.srvpkg", b"downgrade", b"exited status=1")
        send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 2", ok)
    else:
        send(tool + "check", b"Checked example.system-hello 1.0.0-2", ok)
        send(tool + "rollback", b"generation 3.", ok)
        send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 1", ok)
        send("run /usr/bin/srvapp run example.system-hello -- --check", b"Bundle resource: Hello from SrvrOS!", ok)
        send(tool + "remove example.system-hello", b"generation 4.", ok)
        send(tool + "check", b"generation 4.", ok)
        send(tool + "clean", b"Removed 1 unused system archives.", ok)
        send("run /usr/bin/srvapp run example.system-hello -- --check", b"exited status=1")


def boot(base, disk, iso, system=False, automatic=False, background=False, catalog=None, addons=False, live=None, session=None):
    trust = b"System CA bundle: /etc/ssl/certs/ca-certificates.crt" if system else b"CA file SHA-256:"
    accel = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else []
    cmd = ["qemu-system-x86_64", *accel, "-M", "q35", "-m", "512M",
           "-cdrom", str(iso), "-boot", "d",
           "-drive", f"if=none,id=disk,file={disk},format=raw",
           "-device", "ich9-ahci,id=ahci", "-device", "ide-hd,drive=disk,bus=ahci.0",
           "-object", "rng-random,id=rng0,filename=/dev/urandom",
           "-device", "virtio-rng-pci,rng=rng0,disable-legacy=on",
           "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
           "-serial", "stdio", "-display", "none", "-monitor", "none", "-no-reboot"]
    if catalog:
        cmd += ["-qmp", f"unix:{base}/qmp.sock,server=on,wait=off"]
    if background:
        # Withhold metadata before boot. Only the supervisor initiates traffic.
        timestamp = base / "public/trust/metadata/timestamp.json"
        original = timestamp.read_bytes()
        timestamp.unlink()
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as vm:
        def send(command, *markers, timeout=240, desktop=None, drive=None, cut=False):
            if command:
                vm.stdin.write(command.encode() + b"\n")
            output = bytearray()
            until = time.monotonic() + timeout
            while b"\nsrv> " not in output:
                if time.monotonic() >= until:
                    raise RuntimeError(f"timeout after {command!r}")
                if drive:
                    drive(output)
                if select.select([vm.stdout], [], [], 1)[0]:
                    data = vm.stdout.read(16384)
                    if not data:
                        raise RuntimeError("guest exited")
                    output.extend(data)
                    sys.stdout.buffer.write(data)
                    sys.stdout.flush()
                    if cut and b"package power cut ready" in output:
                        vm.kill()
                        if vm.wait(timeout=10) != -signal.SIGKILL:
                            raise RuntimeError("QEMU was not killed at the requested stop point")
                        return
                    if desktop and b"catalog verified." in output and b"deskd: commit" in output:
                        for key in ("f10", "end", "ret"):
                            desktop.call("human-monitor-command", {"command-line": "sendkey " + key})
                            time.sleep(.3)
                        desktop = None
            if cut:
                raise RuntimeError("installer returned before power cut")
            for marker in markers:
                if marker not in output:
                    raise RuntimeError(f"missing guest output {marker!r}")
            return output

        try:
            startup = send("")
            if session:
                return session(send)
            if live:
                return live_commands(base, send, live, startup)
            if addons:
                send("run /usr/bin/cat /usr/share/system-hello/version", b"System Hello revision 1", b"exited status=0")
                send("run /usr/bin/srvapp run example.system-hello -- --check",
                     b"Bundle resource: Hello from SrvrOS!", b"exited status=0")
                for index in (1, 2):
                    send(f"run /usr/bin/sh /fat/repo/profile{index}.sh", b"No installed profile packages.",
                         b"Package is not active in this profile.", b"Bundle resource: Hello from SrvrOS!",
                         b"system-profile-ok")
                print("PASS: system install, upgrade, rollback and shared launch with and without profiles")
                return
            send("run /fat/bin/sh -c dhcp", b"10.0.2.15")
            if catalog in ("browser", "system-browser", "units"):
                return desktop_session(base, send, catalog)
            if catalog:
                return catalog_refresh(base, send, catalog)
            if background:
                return scheduled_refresh(timestamp, original, send)
            send("run /fat/bin/sh /fat/repo/first.sh", b"repository-install-ok", b"example.hello\t1.0.0-1",
                 b"TLS handshake or certificate verification failed", trust,
                 b"Activated system CA generation 1." if automatic else b"Repository generation 1:",
                 b"Downloaded example.hello", b"Bundle resource: Hello from SrvrOS!", b"Root SHA-256:",
                 b"Preferred source: default (priority 750", b"Install example.hello 1.0.0-1",
                 b"Cached example.postcard", b"Using cached example.hello", b"Removed 2 archive(s)",
                 b"Installed example.postcard 1.0.0-1",
                 b"Postcard from example.hello: Hello from SrvrOS!", b"exact package dependency")
            if automatic:
                bundle = base / "next.pem"
                public = repo.OS / "initramfs/etc/ssl/certs/ca-certificates.crt"
                bundle.write_bytes(public.read_bytes() + (base / "private/tls/ca.pem").read_bytes())
                repo.ca_publish(base, bundle)
            catalog_state = repo.read_catalog(base / "private")
            if "delegated" in catalog_state:
                # Replace the offline authority during the signed root transition.
                signer = base / "replacement"
                repo.extras_init(signer, base / "private/publisher.pub")
                archive = base / "public" / catalog_state["packages"]["example.hello"]["path"]
                repo.publish(base, [], rotate=True, extras_key=signer / "extras.pub",
                             extras_metadata=repo.sign_extras(signer, 2, [archive]))
                hello = repo.hello(base, 2)
                repo.publish(base, [hello, repo.build_app(base, "postcard", 2, hello_revision=2)],
                             extras_metadata=repo.sign_extras(signer, 3, [hello]))
                repo.check(base)
            else:
                if not system:
                    repo.publish(base, [], rotate=True)
                    repo.publish(base, [repo.hello(base, 2), repo.build_app(base, "postcard", 2, hello_revision=2)])
                else:
                    repo.publish(base, [repo.hello(base, 2)])
            send("run /fat/bin/sh /fat/repo/second.sh", b"repository-rollback-ok", b"example.hello\t1.0.0-2",
                 b"Activated system CA generation 2." if automatic else b"Repository generation 2:" if system else b"Root version: 2",
                 b"Activated example.hello 1.0.0-1", b"Bundle resource: Hello from SrvrOS!")
        finally:
            vm.terminate()
            try:
                vm.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vm.kill()
    print("PASS: verified HTTPS, CA rejection, dependency planning, Postcard installation, resource lookup, upgrade and rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    system_tests = parser.add_mutually_exclusive_group()
    system_tests.add_argument("--delegations", action="store_true", help="resolve a delegated profile dependency")
    system_tests.add_argument("--tree", action="store_true", help="install and run the native tree utility")
    system_tests.add_argument("--automatic-system", action="store_true", help="supervise opt-in system upgrades")
    system_tests.add_argument("--live-repository", action="store_true", help="install live system packages over HTTPS")
    system_tests.add_argument("--power-recovery", action="store_true", help="kill QEMU across live catalog publication")
    system_tests.add_argument("--live-system", action="store_true", help="install system packages on a running guest")
    system_tests.add_argument("--system-packages", action="store_true", help="boot a signed system application")
    parser.add_argument("--system-ca", action="store_true", help="boot a disposable system trust store")
    parser.add_argument("--auto-ca", action="store_true", help="activate two signed CA generations")
    parser.add_argument("--background-ca", action="store_true", help="check supervised refresh without a profile")
    desktop = parser.add_mutually_exclusive_group()
    desktop.add_argument("--system-browser", dest="catalog", action="store_const", const="system-browser",
                         help="review, install and upgrade shared packages through Packages")
    desktop.add_argument("--units", dest="catalog", action="store_const", const="units",
                         help="install and exercise the Units converter")
    desktop.add_argument("--package-browser", dest="catalog", action="store_const", const="browser",
                         help="install and update an app from the graphical Packages window")
    desktop.add_argument("--catalog", action="store_const", const="refresh", help="check desktop catalog refresh")
    desktop.add_argument("--app-updates", dest="catalog", action="store_const", const="updates",
                         help="check automatic app upgrades at desktop login")
    desktop.add_argument("--dependency-updates", dest="catalog", action="store_const", const="dependencies",
                         help="check coordinated exact dependency upgrades and rollback")
    desktop.add_argument("--missing-dependencies", dest="catalog", action="store_const", const="missing",
                         help="install a new dependency during a desktop upgrade")
    desktop.add_argument("--auto-remove", dest="catalog", action="store_const", const="remove",
                         help="protect a rollback dependency and remove it with the last dependent")
    desktop.add_argument("--auto-clean", dest="catalog", action="store_const", const="clean",
                         help="clean inactive generations at login and after dependency removal")
    desktop.add_argument("--auto-rollback", dest="catalog", action="store_const", const="rollback",
                         help="restore the previous release after a failed managed launch")
    desktop.add_argument("--crash-rollback", dest="catalog", action="store_const", const="crash",
                         help="restore the previous release after a fatal signal in a launched app")
    desktop.add_argument("--coordinated-rollback", dest="catalog", action="store_const", const="coordinated",
                         help="recover an exact dependency pair after a fatal signal")
    desktop.add_argument("--new-dependency-rollback", dest="catalog", action="store_const", const="new-dependency",
                         help="restore an app that installed a new dependency before crashing")
    desktop.add_argument("--rollback-auto-remove", dest="catalog", action="store_const", const="rollback-remove",
                         help="remove newly unused Hello automatically when Postcard rolls back")
    desktop.add_argument("--rollback-auto-clean", dest="catalog", action="store_const", const="rollback-clean",
                         help="reclaim failed Postcard and unused Hello immediately after crash recovery")
    desktop.add_argument("--auto-resume", dest="catalog", action="store_const", const="resume",
                         help="skip a rejected release after cleanup and resume at a newer revision")
    args = parser.parse_args()
    remote = args.live_repository or args.automatic_system or args.tree
    addons = args.system_packages or args.live_system or remote or args.power_recovery
    if (addons or args.delegations) and (args.catalog or args.system_ca or args.auto_ca or args.background_ca):
        parser.error("system package and delegation tests require separate images")
    if args.catalog and (args.system_ca or args.auto_ca or args.background_ca):
        parser.error("desktop tests use a private CA and cannot be combined with system CA tests")
    with tempfile.TemporaryDirectory(prefix="srvr-repo-vm-") as tmp:
        base = Path(tmp)
        repo.initialize(base, system=addons or args.catalog == "system-browser")
        mirror_tls.initialize(base / "private/tls")
        mirror_tls.initialize(base / "private/other")
        if remote:
            with mirror(base) as origin:
                live_repository(base, origin, args.automatic_system, args.tree)
            sys.exit(0)
        if args.live_system or args.power_recovery:
            live_system(base, args.power_recovery)
            sys.exit(0)
        if args.catalog == "system-browser":
            repo.publish(base, [repo.hello(base, 1)])
            with mirror(base) as origin:
                iso = system_iso(base, None, live=True, source=repo.system_config(base, origin))
                disk = disk_image(base, origin, True, False, args.catalog)
                boot(base, disk, iso, catalog=args.catalog)
            sys.exit(0)
        if args.system_packages:
            repo.publish(base, [repo.hello(base, 1)])
        elif args.catalog in STANDALONE_UPDATES:
            repo.publish(base, [repo.build_app(base, "postcard", 1, standalone=True)])
        elif args.catalog == "units":
            repo.publish(base, [repo.build_app(base, "units", 1)])
        elif args.delegations:
            signer = base / "signer"
            repo.extras_init(signer, base / "private/publisher.pub")
            hello = repo.hello(base, 1)
            repo.publish(base, [hello, repo.build_app(base, "postcard", 1)], delegate=["example.hello"],
                         extras_key=signer / "extras.pub", extras_metadata=repo.sign_extras(signer, 1, [hello]))
        else:
            repo.publish(base, [repo.hello(base, 1), repo.build_app(base, "postcard", 1)])
        with mirror(base) as origin:
            automatic = args.auto_ca or args.background_ca
            exercise(base, origin, args.system_ca or automatic, automatic, args.background_ca, args.catalog, args.system_packages)
