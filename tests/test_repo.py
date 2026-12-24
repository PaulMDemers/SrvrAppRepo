"""Cross-check the static mirror with python-tuf and the real srvpkg client."""
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import signal
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

from tuf.ngclient import Updater

import repo
import mirror_tls


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="srvr-repo-")
        self.addCleanup(tmp.cleanup)
        self.base = base = Path(tmp.name)
        self.public = base / "public"
        self.metadata = self.public / "metadata"
        self.root = base / "private/root.json"
        repo.initialize(base)
        self.first = repo.hello(base, 1)
        repo.publish(base, [self.first])
        handler = partial(QuietHandler, directory=str(self.public))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"
        home = base / "home"
        home.mkdir()
        self.env = {**os.environ, "HOME": str(home), "SRVROS_DESKTOP_HOME": str(home),
                    "SRVROS_PROFILE_ID": "12345678-1234-4234-8234-123456789abc",
                    "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
                    "XDG_CACHE_HOME": str(home / ".cache")}

    def cli(self, *args, error=None):
        result = subprocess.run([repo.OS / "build/tools/srvpkg-host", *args], env=self.env,
                                capture_output=True, text=True, timeout=20)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def switch_profile(self):
        home = self.base / "second"
        home.mkdir()
        self.env.update(HOME=str(home), SRVROS_DESKTOP_HOME=str(home),
                        XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
                        XDG_CACHE_HOME=str(home / ".cache"),
                        SRVROS_PROFILE_ID="22345678-1234-4234-8234-123456789abc")

    def trust(self):
        self.cli("trust", self.base / "private/publisher.hex", "Local publisher")

    def tls_mirror(self, directory, version=None, before_get=None):
        requests = []

        class RecordingHandler(QuietHandler):
            def do_GET(self):
                requests.append(self.path)
                if before_get:
                    before_get(self.path)
                super().do_GET()

        handler = partial(RecordingHandler, directory=str(self.public))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        context = mirror_tls.context(directory)
        if version is not None:
            context.minimum_version = context.maximum_version = version
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}", requests

    def installed_mirror(self, before_get=None):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls, before_get=before_get)
        self.cli("update", url, self.root, tls / "ca.pem")
        self.trust()
        self.cli("install", "--repo", "example.hello")
        return url, requests

    def test_sources_pins_and_conflicting_packages(self):
        self.assertIn("No configured", self.cli("sources"))
        self.cli("update", self.origin, self.root)
        other = self.base / "other"
        repo.initialize(other)
        repo.publish(other, [repo.hello(other, 2)])
        handler = partial(QuietHandler, directory=str(other / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        opt = ("--source", "extras-2")
        self.cli(*opt, "update", origin, other / "private/root.json")
        listing = self.cli("sources")
        self.assertIn("[default]\nOrigin: " + self.origin, listing)
        self.assertIn("[extras-2]\nOrigin: " + origin, listing)
        self.assertEqual(self.cli("source"), self.cli("--source", "default", "source"))
        self.cli(*opt, "update", self.origin, self.root, error="pinned root")
        self.assertIn("1.0.0-1", self.cli("search", "hello"))
        self.assertIn("1.0.0-2", self.cli(*opt, "search", "hello"))
        self.assertEqual(self.cli("search", "--all", "hello").count("example.hello"), 2)
        self.cli("trust", other / "private/publisher.hex", "Other")
        self.cli(*opt, "plan", "example.hello")
        self.cli(*opt, "install", "--repo", "example.hello")
        self.assertIn("1.0.0-2", self.cli("list"))
        (self.metadata / "targets.json").write_bytes(b"{}")
        repo.publish(other, [repo.hello(other, 3)])
        self.cli("update", "--all", error="[default]")
        self.assertIn("1.0.0-3", self.cli(*opt, "search", "hello"))
        self.assertIn("1.0.0-1", self.cli("search", "hello"))

    def review_while(self, package, count, change, error):
        tool = repo.OS / "build/tests/package-browser-host"
        with subprocess.Popen([tool, "default", package], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=self.env) as browser:
            try:
                lines = []
                while True:
                    self.assertTrue(select.select([browser.stdout], [], [], 30)[0], "review timed out")
                    line = browser.stdout.readline()
                    if not line:
                        self.fail(f"review failed before confirmation: {browser.stderr.read()}")
                    if line.startswith(b"Review ready"):
                        self.assertEqual(line.strip(), f"Review ready {count}".encode())
                        break
                    lines.append(line)
                change()
                _, stderr = browser.communicate(b"y", timeout=30)
                self.assertEqual(browser.returncode, 1, lines)
                self.assertIn(error, stderr.decode())
            finally:
                if browser.poll() is None:
                    browser.kill()

    def test_browser_confirmation_rechecks_catalog(self):
        self.trust()
        self.cli("update", self.origin, self.root)

        def advance():
            repo.publish(self.base, [repo.hello(self.base, 2)])
            self.cli("update")

        self.review_while("example.hello", 1, advance, "Catalog changed")
        self.assertNotIn("example.hello", self.cli("list"))

    def test_browser_confirmation_rechecks_dependencies(self):
        self.trust()
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.review_while("example.postcard", 2, lambda: self.cli("install", "--repo", "example.hello"),
                          "package plan changed")
        self.assertNotIn("example.postcard", self.cli("list"))
        self.assertIn("example.hello", self.cli("list"))

    def test_browser_confirmation_rechecks_hold(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        self.cli("install", "--repo", "example.hello")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("update")
        self.review_while("example.hello", 1, lambda: self.cli("hold", "example.hello"), "held")
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_offline_cache_graph_without_network(self):
        self.trust()
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.assertIn("empty", self.cli("cache", "--list"))
        cached = self.cli("cache", "example.postcard")
        self.assertIn("Cached example.hello", cached)
        self.assertIn("Cached example.postcard", cached)
        self.assertIn("Cached 2", self.cli("cache", "--list"))
        self.assertNotIn("example.postcard", self.cli("list"))
        self.public.rename(self.base / "disconnected")
        self.assertIn("Using cached example.hello", self.cli("plan", "--offline", "example.postcard"))
        self.assertIn("Installed example.postcard", self.cli("install", "--offline", "example.postcard"))
        self.assertIn("example.hello", self.cli("list"))
        self.assertIn("Removed 2", self.cli("cache", "--clean"))
        self.assertIn("example.postcard", self.cli("list"))

    def test_offline_cache_source_and_release_isolation(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        extra = ("--source", "extras")
        self.cli(*extra, "update", self.origin, self.root)
        self.cli(*extra, "cache", "example.hello")
        self.cli("install", "--offline", "example.hello", error="unavailable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli(*extra, "update")
        self.cli(*extra, "install", "--offline", "example.hello", error="before going offline")
        self.assertNotIn("example.hello", self.cli("list"))
        self.cli(*extra, "cache", "example.hello")
        self.assertIn("1.0.0-2", self.cli(*extra, "install", "--offline", "example.hello"))
        self.assertIn("Removed 2", self.cli(*extra, "cache", "--clean"))

    def test_offline_cache_rechecks_trust_and_metadata(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        self.cli("cache", "example.hello")
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros"
        key, = (config / "package-keys").iterdir()
        key.unlink()
        self.cli("install", "--offline", "example.hello", error="trusted publisher")
        self.trust()
        active = config / "repository/active"
        lines = active.read_bytes().split(b"\n")
        old = datetime.now(timezone.utc) - timedelta(days=2)
        repo.publish(self.base, [], old)
        lines[2:5] = [(self.metadata / f"{role}.json").read_bytes() for role in ("timestamp", "snapshot", "targets")]
        active.write_bytes(b"\n".join(lines))
        self.cli("install", "--offline", "example.hello", error="expired")
        self.assertNotIn("example.hello", self.cli("list"))
        self.assertIn("Removed 1", self.cli("cache", "--clean"))

    def test_offline_cache_tampering_and_missing_dependency(self):
        self.trust()
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.cli("cache", "example.postcard")
        directory = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/archives-default"
        archive = directory / hashlib.sha256(self.first.read_bytes()).hexdigest()
        saved = archive.read_bytes()
        archive.unlink()
        self.cli("install", "--offline", "example.postcard", error="before going offline")
        self.assertNotIn("example.postcard", self.cli("list"))
        archive.symlink_to(self.first)
        self.cli("install", "--offline", "example.postcard", error="before going offline")
        self.cli("cache", "--clean", error="Invalid cached archive")
        self.assertEqual(self.first.read_bytes(), saved)
        archive.unlink()
        self.cli("cache", "example.postcard")
        archive.write_bytes(saved[:64] + b"!" + saved[65:])
        self.cli("install", "--offline", "example.postcard", error="srvpkg:")
        self.assertNotIn("example.postcard", self.cli("list"))
        self.assertNotIn("example.hello", self.cli("list"))

    def test_source_priority_is_opt_in_and_profile_local(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        extras = ("--source", "extras")
        self.assertIn("Priority: 500", self.cli("priority"))
        for invalid in ("-1", "001", "1000", "abc", ""):
            self.cli("priority", invalid, error="0 to 999")
        self.cli(*extras, "priority", "700", error="Configure")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli(*extras, "update", self.origin, self.root)
        self.assertIn("Preferred source: extras", self.cli("candidates", "example.hello"))
        self.assertIn("1.0.0-2", self.cli("--preferred", "plan", "example.hello"))
        self.cli("priority", "600")
        self.assertIn("Preferred source: default", self.cli("candidates", "example.hello"))
        self.assertIn("1.0.0-1", self.cli("--preferred", "install", "--repo", "example.hello"))
        self.cli(*extras, "priority", "700")
        self.assertIn("Preferred source: extras", self.cli("--preferred", "upgrade", "--plan", "example.hello"))
        self.cli("--preferred", "upgrade", "example.hello")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertIn("1.0.0-1", self.cli("search", "Hello"))
        self.cli(*extras, "priority", "0")
        self.assertIn("1.0.0-2", self.cli(*extras, "search", "Hello"))
        self.assertIn("Preferred source: default", self.cli("candidates", "example.hello"))
        self.cli("priority", "0")
        self.cli("--preferred", "plan", "example.hello", error="eligible repository")
        self.switch_profile()
        self.cli("update", self.origin, self.root)
        self.assertIn("Priority: 500", self.cli("priority"))

    def test_source_priority_conflicting_equal_release_and_damaged_records(self):
        self.cli("update", self.origin, self.root)
        other = self.base / "other"
        repo.initialize(other)
        repo.publish(other, [repo.hello(other, 1)])
        handler = partial(QuietHandler, directory=str(other / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        opt = ("--source", "extras")
        self.cli(*opt, "update", f"http://127.0.0.1:{server.server_port}", other / "private/root.json")
        self.cli("--preferred", "plan", "example.hello", error="Conflicting archives")
        self.cli(*opt, "priority", "750")
        self.trust()
        self.cli("--preferred", "install", "--repo", "example.hello", error="trusted publisher")
        self.assertNotIn("example.hello", self.cli("list"))
        directory = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        (directory / "priority-extras").write_text("invalid")
        self.cli("candidates", "example.hello", error="Invalid stored")
        self.cli(*opt, "priority", "300")
        (directory / "active-extras").write_text("invalid")
        self.cli("--preferred", "plan", "example.hello", error="Cannot determine preferred")
        self.cli(*opt, "priority", "0")
        self.cli("--preferred", "plan", "example.hello")

    def test_sources_never_share_enrollment_even_at_the_same_origin(self):
        url, requests = self.installed_mirror()
        opt = ("--source", "beta")
        app = "example.hello"
        self.cli(*opt, "update", url, self.root, self.base / "private/tls/ca.pem")
        self.cli("auto-refresh", "enable")
        self.cli(*opt, "auto-refresh", "enable")
        self.cli(*opt, "auto-update", "enable", app)
        self.assertIn("disabled", self.cli("auto-update", "status", app))
        self.cli("auto-update", "disable", app, error="another source")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("auto-refresh", "disable")
        requests.clear()
        result = self.cli("auto-update", "check", "--all")
        self.assertIn("[beta]", result)
        self.assertNotIn("[default]", result)
        self.assertEqual(requests.count("/metadata/timestamp.json"), 1)
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertIn("enabled", self.cli(*opt, "auto-update", "status", app))
        self.cli(*opt, "auto-update", "disable", app)

    def test_sources_names_and_limit(self):
        for name in ("", ".", "../etc", "Bad", "a/b", "a b", "1", "-x", "a" * 32):
            self.cli("--source", name, "source", error="Invalid repository source")
        self.cli("--source", "test", "install", self.first, error="Usage")
        self.cli("--source", "test", "hold", "example.hello", error="Usage")
        self.cli("update", self.origin, self.root)
        folder = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        for i in range(15):
            (folder / f"active-test{i}").write_bytes((folder / "active").read_bytes())
            (folder / f"clock-test{i}").write_bytes((folder / "clock").read_bytes())
        self.cli("--source", "extra", "update", self.origin, self.root, error="Too many")
        self.cli("--source", "test0", "update")
        (folder / "active-test0").unlink()
        (folder / "active-test0").symlink_to("active")
        self.cli("--source", "test0", "source", error="Cannot read")

    def allow_missing(self, before_get=None):
        _, requests = self.installed_mirror(before_get)
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello", "--install-missing")
        requests.clear()
        return requests

    def test_new_dependencies_need_separate_consent_and_share_one_download(self):
        _, requests = self.installed_mirror()
        app = "example.hello"
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", app)
        repo.publish(self.base, [self.fixture("hello", [("left", 1), ("right", 1)], revision=2),
                                 self.fixture("left", [("shared", 1)]),
                                 self.fixture("right", [("shared", 1)]), self.fixture("shared", [])])
        requests.clear()
        self.cli("auto-update", "check", error="exact package dependency")
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 1)
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("auto-update", "enable", app, "--install-missing")
        requests.clear()
        self.cli("auto-update", "check")
        downloads = [path for path in requests if path.startswith("/pool/")]
        self.assertEqual(len(downloads), 4)
        self.assertEqual(len(set(downloads)), 4)
        installed = self.cli("list")
        self.assertIn("example.hello\t1.0.0-2", installed)
        for name in ("left", "right", "shared"):
            self.assertIn(f"example.{name}\t1.0.0-1", installed)
            self.assertIn("disabled", self.cli("auto-update", "status", "example." + name))
        self.assertIn("missing dependencies enabled", self.cli("auto-update", "status", app))
        self.cli("remove", "example.shared", error="dependency")
        self.cli("rollback", app)
        self.assertIn("example.shared", self.cli("list"))
        self.assertIn("disabled", self.cli("auto-update", "status", app))

    def test_new_dependency_cannot_upgrade_unenrolled_package(self):
        repo.publish(self.base, [self.fixture("reader", [])])
        requests = self.allow_missing()
        self.cli("install", "--repo", "example.reader")
        repo.publish(self.base, [self.fixture("hello", [("reader", 2)], revision=2),
                                 self.fixture("reader", [], revision=2)])
        requests.clear()
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 1)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)

    def test_new_dependencies_reject_incomplete_conflicting_and_cyclic_pins(self):
        self.allow_missing()
        original = self.cli("list")
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [("missing", 1)])])
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(self.cli("list"), original)
        repo.publish(self.base, [self.fixture("hello", [("reader", 2)], revision=3),
                                 self.fixture("reader", [("hello", 3)], revision=2)])
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(self.cli("list"), original)
        repo.publish(self.base, [self.fixture("hello", [("reader", 3)], revision=4),
                                 self.fixture("reader", [], revision=3, application="example.hello")])
        self.cli("auto-update", "check", error="conflicts")
        self.assertEqual(self.cli("list"), original)

    def test_new_dependency_rejects_another_trusted_signer(self):
        self.allow_missing()
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2)])
        other = self.base / "other"
        repo.initialize(other)
        self.cli("trust", other / "private/publisher.hex", "Second publisher")
        for ext in ("pub", "pem"):
            file = "publisher." + ext
            shutil.copyfile(other / "private" / file, self.base / "private" / file)
        repo.publish(self.base, [self.fixture("reader", [])])
        self.cli("auto-update", "check", error="Dependency publisher differs")
        self.assertNotIn("example.reader", self.cli("list"))
        self.assertIn("example.hello\t1.0.0-1", self.cli("list"))

    def test_new_dependency_respects_opt_out_and_concurrent_install(self):
        waiting = threading.Event()
        release = threading.Event()
        selected = None

        def pause(path):
            if path == selected:
                waiting.set()
                release.wait(timeout=12)

        self.allow_missing(pause)
        archive = self.fixture("reader", [])
        selected = "/pool/" + hashlib.sha256(archive.read_bytes()).hexdigest() + ".srvpkg"
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2), archive])
        for action in ("opt-out", "install"):
            waiting.clear()
            release.clear()
            self.cli("auto-update", "enable", "example.hello", "--install-missing")
            with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-update", "check"],
                                  env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                try:
                    self.assertTrue(waiting.wait(timeout=6))
                    if action == "opt-out":
                        self.cli("auto-update", "enable", "example.hello")
                    else:
                        self.cli("install", archive)
                finally:
                    release.set()
                _, stderr = proc.communicate(timeout=6)
                self.assertNotEqual(proc.returncode, 0, stderr)
                self.assertIn("disabled during download" if action == "opt-out" else "conflicts", stderr)
            self.assertIn("example.hello\t1.0.0-1", self.cli("list"))
            if action == "opt-out":
                self.assertNotIn("example.reader", self.cli("list"))
        self.assertIn("example.reader", self.cli("list"))

    def test_new_dependency_group_recovers_before_first_install_marker(self):
        self.allow_missing()
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [])])
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        blocker = store / ".package-group.pending"
        blocker.mkdir()
        self.cli("auto-update", "check", error="storage")
        self.assertNotIn("example.reader", self.cli("list"))
        self.assertIn("example.hello\t1.0.0-1", self.cli("list"))
        blocker.rmdir()
        self.cli("clean")
        self.cli("auto-update", "check")
        # Recreate an interruption immediately before the new app's marker.
        names = ("example.hello", "example.reader")
        journal = store / ".package-group"
        record = struct.pack("<I", len(names))
        for name in names:
            path = store / name / "active"
            record += struct.pack("64s40s40s", name.encode(), *path.read_bytes().splitlines())
        journal.write_bytes(record.ljust(4 + 16 * 144, b"\0"))
        path.unlink()
        self.assertIn("example.reader", self.cli("list"))
        self.cli("auto-clean", "plan", error="storage")
        self.assertTrue(journal.exists())
        self.assertFalse(path.exists())
        self.cli("auto-clean", "enable")
        self.cli("auto-clean", "check")
        self.assertFalse(journal.exists())
        self.assertTrue(path.is_file())
        self.assertIn("example.reader", self.cli("list"))

    def enroll_pair(self, before_get=None):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        _, requests = self.installed_mirror(before_get)
        self.cli("install", "--repo", "example.postcard")
        self.cli("auto-refresh", "enable")
        for name in ("hello", "postcard"):
            self.cli("auto-update", "enable", "example." + name)
        requests.clear()
        return requests

    def publish_pair(self, revision):
        hello = repo.hello(self.base, revision)
        postcard = repo.build_app(self.base, "postcard", revision, hello_revision=revision)
        repo.publish(self.base, [hello, postcard])
        return postcard

    def broken_launch(self, selector="example.hello", command="run"):
        result = subprocess.run([repo.OS / "build/tools/srvapp-host", command, selector],
                                env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result)
        return result.stderr

    def upgraded_hello(self, before_get=None):
        _, requests = self.installed_mirror(before_get)
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        current, previous = (app / "active").read_text().splitlines()
        return app, app / current, app / previous, requests

    def installed_crash_fixture(self, coordinated=False):
        # The launcher executes this test binary on the host. Use a signed,
        # static native test release instead of executing a guest ELF here.
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            self.skipTest("requires native x86_64 Linux execution")
        binary = self.base / "test-release"
        subprocess.run(["cc", "-static", "-no-pie", Path(__file__).with_name("crash_app.c"),
                        "-o", binary], check=True)
        if coordinated:
            requests = self.enroll_pair()
        else:
            _, requests = self.installed_mirror()
            self.cli("auto-refresh", "enable")
            self.cli("auto-update", "enable", "example.hello")
        packages = [repo.build_app(self.base, "hello", 2, executable=binary)]
        if coordinated:
            packages.append(repo.build_app(self.base, "postcard", 2, hello_revision=2))
        repo.publish(self.base, packages)
        self.cli("auto-update", "check")
        requests.clear()
        return requests

    def run_fixture(self, *args):
        return subprocess.run([repo.OS / "build/tools/srvapp-host", "run", "example.hello", "--", *args],
                              env=self.env, cwd=self.base, capture_output=True, text=True, timeout=10)

    def test_crash_rollback_distinguishes_exit_codes_and_signals(self):
        requests = self.installed_crash_fixture()
        self.cli("auto-rollback", "enable")
        self.assertIn("after a crash disabled", self.cli("auto-rollback", "status"))
        self.assertEqual(self.run_fixture().returncode, -signal.SIGABRT)
        self.assertIn("1.0.0-2", self.cli("list"))
        self.cli("auto-rollback", "enable", "--on-crash")
        self.assertIn("after a crash enabled", self.cli("auto-rollback", "status"))
        for arg, code in [("--healthy", 0), ("--ordinary", 134), ("--terminate", 143)]:
            result = self.run_fixture(arg)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertNotIn("restored", result.stderr)
            self.assertIn("1.0.0-2", self.cli("list"))
        result = self.run_fixture()
        self.assertEqual(result.returncode, 134)
        self.assertIn("restored previous release of example.hello after crash", result.stderr)
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertIn("suspended until a release newer than 1.0.0-2", self.cli("auto-update", "status", "example.hello"))
        self.assertEqual(requests, [])
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))

    def crash_while(self, change, *flags):
        self.cli("auto-rollback", "enable", "--on-crash", *flags)
        command = [repo.OS / "build/tools/srvapp-host", "run", "example.hello", "--", "--wait"]
        with subprocess.Popen(command, env=self.env, cwd=self.base, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as running:
            try:
                self.assertTrue(select.select([running.stdout], [], [], 10)[0])
                self.assertEqual(running.stdout.readline().strip(), "Test release started")
                change()
                _, errors = running.communicate("x\n", timeout=10)
                self.assertEqual(running.returncode, 134, errors)
                self.assertNotIn("restored", errors)
            finally:
                if running.poll() is None:
                    running.communicate(timeout=10)

    def test_crash_rollback_rechecks_opt_out_and_policy_damage(self):
        self.installed_crash_fixture()
        self.crash_while(lambda: self.cli("auto-rollback", "disable"))
        self.crash_while(lambda: self.cli("auto-rollback", "enable"))
        policy = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/auto-rollback"
        self.crash_while(lambda: policy.write_bytes(b"enabled\non-crash"))
        self.assertIn("1.0.0-2", self.cli("list"))

    def test_crash_rollback_does_not_revert_a_newer_upgrade(self):
        self.installed_crash_fixture()
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.crash_while(lambda: self.cli("auto-update", "check"))
        self.assertIn("1.0.0-3", self.cli("list"))
        self.assertIn("enabled", self.cli("auto-update", "status", "example.hello"))

    def test_crash_rollback_respects_repository_lock_and_reverse_pins(self):
        self.installed_crash_fixture()
        self.cli("auto-rollback", "enable", "--on-crash")
        lock = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/lock"
        with lock.open("r+b") as handle:
            fcntl.lockf(handle, fcntl.LOCK_EX)
            self.assertEqual(self.run_fixture().returncode, 134)
        self.assertIn("1.0.0-2", self.cli("list"))
        self.cli("install", repo.build_app(self.base, "postcard", 1, hello_revision=2))
        self.assertEqual(self.run_fixture().returncode, 134)
        self.assertIn("1.0.0-2", self.cli("list"))
        self.cli("remove", "example.postcard")
        self.assertIn("restored previous", self.run_fixture().stderr)

    def test_launch_rollback_requires_consent_and_stops_reinstall(self):
        self.assertIn("disabled", self.cli("auto-rollback", "status"))
        app, current, previous, requests = self.upgraded_hello()
        (current / "Contents/bin/hello").unlink()
        active = (app / "active").read_bytes()
        self.assertNotIn("restored", self.broken_launch())
        self.cli("auto-rollback", "enable")
        self.assertIn("enabled", self.cli("auto-rollback", "status"))
        self.assertNotIn("restored", self.broken_launch(command="inspect"))
        self.assertNotIn("restored", self.broken_launch(current))
        self.cli("auto-rollback", "disable")
        self.assertNotIn("restored", self.broken_launch())
        self.assertEqual((app / "active").read_bytes(), active)
        self.cli("auto-rollback", "enable")
        requests.clear()
        self.assertIn("restored previous release of example.hello", self.broken_launch())
        self.assertEqual(requests, [])
        self.assertEqual((app / "active").read_text(), previous.name + "\n\n")
        self.assertIn("suspended until a release newer than 1.0.0-2", self.cli("auto-update", "status", "example.hello"))
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("rollback", "example.hello", error="No rollback")
        self.cli("clean")
        self.assertFalse(current.exists())
        self.assertTrue(previous.exists())

    def test_holds_offline_and_profile_scoped(self):
        self.assertIn("No package holds", self.cli("holds"))
        self.cli("hold", "../bad", error="Invalid package ID")
        for name in ("example.hello", "example.reader", "example.hello"):
            self.cli("hold", name)
        self.assertCountEqual(self.cli("holds").splitlines(), ["example.hello", "example.reader"])
        self.cli("unhold", "example.reader")
        self.assertEqual(self.cli("holds").strip(), "example.hello")
        self.trust()
        self.cli("install", self.first)
        self.cli("remove", "example.hello")
        self.assertEqual(self.cli("holds").strip(), "example.hello")
        self.assertIn("ok\tunhold\texample.reader", self.cli("history"))
        self.switch_profile()
        self.assertIn("No package holds", self.cli("holds"))

    def test_holds_keep_enrollment_and_rejection(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        self.cli("hold", app.name)
        self.assertIn("held", self.cli("auto-update", "status", app.name))
        requests.clear()
        self.cli("auto-update", "check")
        self.assertIn("Held", self.cli("auto-update", "plan"))
        self.cli("unhold", app.name)
        self.assertIn("Suspended", self.cli("auto-update", "plan"))
        self.cli("hold", app.name)
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-update", "check")
        self.assertFalse(any(p.startswith("/pool/") for p in requests))
        self.cli("unhold", app.name)
        self.assertIn("Resume", self.cli("auto-update", "plan"))
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-3", self.cli("list"))

    def test_holds_cancel_coordinated_update_during_download(self):
        waiting, release = threading.Event(), threading.Event()
        waiting.set()

        def pause(path):
            if path.startswith("/pool/") and not waiting.is_set():
                waiting.set()
                release.wait(timeout=15)

        self.enroll_pair(pause)
        self.publish_pair(2)
        waiting.clear()
        with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-update", "check"],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.assertTrue(waiting.wait(timeout=10))
                self.cli("hold", "example.hello")
            finally:
                release.set()
            _, stderr = proc.communicate(timeout=10)
            self.assertNotEqual(proc.returncode, 0, stderr)
            self.assertIn("held during download", stderr)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        self.cli("unhold", "example.hello")
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)

    def test_holds_block_new_dependency_and_recovery_removal(self):
        requests = self.allow_missing()
        self.cli("hold", "example.reader")
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [])])
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(sum(p.startswith("/pool/") for p in requests), 1)
        self.assertNotIn("example.reader", self.cli("list"))
        self.assertIn("Dependency is held.", self.cli("history", "example.reader", "--failed"))
        self.cli("unhold", "example.reader")
        self.cli("auto-update", "check")
        self.cli("hold", "example.reader")
        self.cli("auto-remove", "enable")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        self.reject_hello_update(app)
        self.assertIn("example.reader", self.cli("list"))
        self.assertIn("No unused", self.cli("auto-remove", "plan"))
        self.cli("unhold", "example.reader")
        self.assertIn("example.reader", self.cli("auto-remove", "check"))

    def test_marks_manual_retains_chain_and_auto_requires_active_pin(self):
        self.install_chain()
        self.cli("mark", "auto", "example.both", error="No active package requires")
        self.cli("mark", "manual", "example.left")
        self.assertIn("Dependency mark: none", self.cli("show", "example.left"))
        self.cli("mark", "manual", "example.right")
        self.cli("mark", "auto", "example.right")
        self.assertIn("Dependency mark: automatic", self.cli("show", "example.right"))
        self.assertIn("ok\tmark-auto\texample.right", self.cli("history"))
        self.cli("auto-remove", "enable")
        self.cli("remove", "example.both")
        current = self.cli("list")
        self.assertIn("example.hello", current)
        self.assertIn("example.left", current)
        self.assertNotIn("example.right", current)
        self.cli("mark", "auto", "example.left", error="No active package requires")
        self.cli("mark", "manual", "example.absent", error="not active")
        self.cli("mark", "manual", "../other", error="Invalid package ID")
        self.cli("mark", "unknown", "example.hello", error="Usage")

    def test_marks_preserve_rollback_protection(self):
        self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        self.cli("mark", "auto", "example.hello", error="rollback-protected")
        self.assertIn("Rollback: 1.0.0-1", self.cli("show", "example.hello"))

    def test_manual_upgrade_without_automatic_consent(self):
        _, requests = self.installed_mirror()
        repo.publish(self.base, [repo.hello(self.base, 2)])
        requests.clear()
        self.assertIn("No newer releases", self.cli("list", "--upgradable"))
        self.cli("upgrade", "example.hello", error="newer release")
        self.assertEqual(requests, [])
        self.cli("update")
        self.cli("hold", "example.hello")
        requests.clear()
        self.assertIn("Package is held", self.cli("list", "--upgradable"))
        self.cli("upgrade", "example.hello", error="held")
        self.cli("unhold", "example.hello")
        self.assertIn("example.hello\t1.0.0-1\t1.0.0-2\tCandidate", self.cli("list", "--upgradable"))
        self.assertEqual(requests, [])
        self.assertIn("Would upgrade example.hello", self.cli("upgrade", "--plan", "example.hello"))
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("upgrade", "example.hello")
        self.assertIn("example.hello\t1.0.0-2", self.cli("list"))
        self.assertIn("disabled", self.cli("auto-update", "status", "example.hello"))
        self.assertIn("disabled", self.cli("auto-refresh", "status"))
        self.assertIn("ok\tupgrade\texample.hello\t1.0.0-2", self.cli("history"))
        self.cli("rollback", "example.hello")

    def test_manual_upgrade_group_is_explicit_and_atomic(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        self.cli("install", "--repo", "example.postcard")
        postcard = self.publish_pair(2)
        self.cli("update")
        before = self.cli("list")
        group = ("upgrade", "--group", "example.hello", "example.postcard")
        home = Path(self.env["HOME"])
        snapshot = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
        self.cli("upgrade", "--plan", "example.hello", error="dependency")
        self.assertEqual(self.cli("upgrade", "--plan", *group[2:]).count("Would upgrade"), 2)
        self.assertEqual(snapshot, {p: p.read_bytes() for p in home.rglob("*") if p.is_file()})
        self.cli("upgrade", "example.hello", error="dependency")
        self.cli("upgrade", "--group", "example.hello", "example.hello", error="Duplicate")
        self.cli("upgrade", "--group", "example.hello", "example.other", error="not active")
        self.cli("upgrade", "--group", *(["example.hello"] * 17), error="1 to 16")
        self.cli("hold", "example.postcard")
        self.cli(*group, error="held")
        self.cli("unhold", "example.postcard")
        blob = self.public / "pool" / (hashlib.sha256(postcard.read_bytes()).hexdigest() + ".srvpkg")
        blob.write_bytes(b"broken")
        self.cli(*group, error="srvpkg:")
        self.assertEqual(before, self.cli("list"))
        blob.write_bytes(postcard.read_bytes())
        self.cli(*group)
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        self.assertIn("1.0.0-2\tgroup", self.cli("history", "example.hello"))
        self.cli("rollback", *group[1:])
        self.assertEqual(before, self.cli("list"))

    def test_manual_upgrade_preserves_rejection_and_never_adds_dependencies(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        requests.clear()
        self.assertIn("suspended", self.cli("list", "--upgradable"))
        self.cli("upgrade", app.name, error="suspended")
        self.assertEqual(requests, [])
        repo.publish(self.base, [self.fixture("hello", [("left", 1)], revision=3), self.fixture("left", [])])
        self.cli("update")
        self.cli("upgrade", app.name, error="dependency")
        self.assertNotIn("example.left", self.cli("list"))
        self.assertIn("suspended", self.cli("auto-update", "status", app.name))

    def test_manual_upgrade_rechecks_earlier_member_after_download(self):
        def hold_during_second_download(path):
            if enabled and path.startswith("/pool/") and len(downloads) < 2:
                downloads.append(path)
                if len(downloads) == 2:
                    self.cli("hold", "example.hello")

        downloads, enabled = [], False
        self.enroll_pair(hold_during_second_download)
        self.publish_pair(2)
        self.cli("update")
        enabled = True
        self.cli("upgrade", "--group", "example.hello", "example.postcard", error="held")
        self.assertEqual(len(downloads), 2)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)

    def test_manual_upgrade_rejects_catalog_change(self):
        def change_catalog(path):
            nonlocal enabled
            if enabled and path.startswith("/pool/"):
                enabled = False
                repo.publish(self.base, [])
                self.cli("update")

        enabled = False
        self.installed_mirror(change_catalog)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("update")
        enabled = True
        self.cli("upgrade", "example.hello", error="Catalog changed or expired")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertIn("Catalog changed", self.cli("history", "--failed"))

    def test_update_plan_uses_only_cached_metadata(self):
        _, requests = self.installed_mirror()
        self.assertIn("Paused", self.cli("auto-update", "plan"))
        self.cli("auto-refresh", "enable")
        self.assertIn("not enrolled", self.cli("auto-update", "plan"))
        self.cli("auto-update", "enable", "example.hello", "--install-missing")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        requests.clear()
        self.assertIn("Keep (no newer release)", self.cli("auto-update", "plan"))
        self.assertEqual(requests, [])
        self.cli("auto-refresh", "check")
        requests.clear()
        home = Path(self.env["HOME"])
        def snapshot():
            return {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
        before = snapshot()
        plan = self.cli("auto-update", "plan", "example.hello")
        self.assertIn("example.hello\t1.0.0-1\t1.0.0-2\tyes\tUpdate", plan)
        self.assertIn("1 candidate(s) in 1 package(s)", plan)
        self.cli("auto-update", "plan", "example.hell", error="not active")
        self.cli("auto-update", "plan", "../other", error="Invalid package ID")
        self.cli("auto-update", "plan", "example.hello", "extra", error="Usage")
        self.assertEqual(requests, [])
        self.assertEqual(snapshot(), before)
        self.cli("auto-refresh", "disable")
        self.assertIn("Paused", self.cli("auto-update", "plan"))

    def test_update_plan_filters_and_verifies_catalog(self):
        requests = self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-refresh", "check")
        requests.clear()
        plan = self.cli("auto-update", "plan")
        self.assertIn("2 candidate(s) in 2 package(s)", plan)
        self.assertNotIn("example.postcard", self.cli("auto-update", "plan", "example.hello"))
        self.cli("auto-update", "disable", "example.postcard")
        self.assertIn("1 candidate(s) in 2 package(s)", self.cli("auto-update", "plan"))
        active = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/active"
        data = active.read_bytes()
        offset = data.index(b'"sig":"') + len(b'"sig":"')
        changed = b"1" if data[offset:offset + 1] == b"0" else b"0"
        active.write_bytes(data[:offset] + changed + data[offset + 1:])
        self.assertEqual("", self.cli("auto-update", "plan", error="Invalid"))
        self.assertEqual(requests, [])

    def test_update_plan_preserves_suspension(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        self.assertIn("Suspended until newer than 1.0.0-2", self.cli("auto-update", "plan"))
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-refresh", "check")
        requests.clear()
        self.assertIn("example.hello\t1.0.0-1\t1.0.0-3\tno\tResume", self.cli("auto-update", "plan"))
        self.assertIn("suspended", self.cli("auto-update", "status", app.name))
        self.assertEqual(requests, [])
        self.cli("auto-update", "check")
        self.assertIn("Keep (no newer release)", self.cli("auto-update", "plan"))

    def test_history_rollback_cleanup_and_resume(self):
        app, _, _, _ = self.upgraded_hello()
        self.cli("auto-clean", "enable")
        self.reject_hello_update(app)
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-update", "check")
        history = self.cli("history", app.name)
        rows = [line.split("\t") for line in history.splitlines()[1:]]
        self.assertEqual([(r[2], r[4]) for r in rows], [
            ("resume", "1.0.0-3"), ("suspend", "1.0.0-2"), ("auto-rollback", "1.0.0-1"),
            ("launch", "1.0.0-2"), ("auto-update", "1.0.0-2"), ("install", "1.0.0-1")])
        self.assertEqual(datetime.fromisoformat(rows[0][0].replace("Z", "+00:00")).tzinfo, timezone.utc)
        self.assertIn("failed\tlaunch\texample.hello\t1.0.0-2\tLaunch failure.", self.cli("history", "--failed"))
        self.assertIn("ok\tclean\t-\t-\tRemoved 1 generation", self.cli("history"))

    def test_history_filters_dependencies_and_preview(self):
        self.assertIn("No matching", self.cli("history"))
        self.install_chain()
        self.cli("remove", "example.hello", error="dependency")
        before = self.cli("history")
        self.assertIn("install-dependency\texample.hello\t1.0.0-1", before)
        self.assertIn("install\texample.both\t1.0.0-1", before)
        self.cli("auto-remove", "plan")
        self.cli("auto-clean", "plan")
        self.cli("list")
        self.assertEqual(before, self.cli("history"))
        self.cli("auto-remove", "enable")
        self.cli("remove", "example.both")
        self.assertIn("auto-remove\texample.hello", self.cli("history", "example.hello"))
        failed = self.cli("history", "--failed", "example.hello")
        self.assertIn("failed\tremove\texample.hello\t-\tAn exact package dependency", failed)
        self.assertEqual(failed, self.cli("history", "example.hello", "--failed"))
        self.assertEqual(len(failed.splitlines()), 2)
        self.assertIn("No matching", self.cli("history", "example.hell"))
        for args in (("--failed", "--failed"), ("--unknown",), ("a", "b"), ("../bad",)):
            self.cli("history", *args, error="Usage")

    def test_history_limit_and_private_arguments(self):
        self.trust()
        self.cli("install", self.first)
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        log = config / "history.tsv"
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        log.write_bytes(log.read_bytes() * 128)
        self.cli("install", self.base / "private-argument", error="srvpkg:")
        history = self.cli("history")
        self.assertEqual(len(history.splitlines()), 129)
        self.assertIn("failed\tinstall\t-\t-", history.splitlines()[1])
        self.assertNotIn("private-argument", history)
        self.assertNotIn(str(self.base), history)
        self.cli("rollback", "example.hello", error="No rollback")
        self.assertIn("failed\trollback\texample.hello", self.cli("history", "--failed"))
        self.switch_profile()
        self.assertIn("No matching", self.cli("history"))

    def test_history_storage_failure_is_nonfatal(self):
        self.trust()
        self.cli("install", self.first)
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        log = config / "history.tsv"
        original = log.read_bytes()
        with (config / ".history-lock").open("r+") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX)
            self.cli("install", repo.hello(self.base, 2))
        self.assertEqual(log.read_bytes(), original)
        log.write_bytes(original + b"damaged")
        self.cli("history", error="Cannot read package history")
        self.cli("rollback", "example.hello")
        self.assertEqual(log.read_bytes(), original + b"damaged")
        log.unlink()
        log.symlink_to(self.root)
        root = self.root.read_bytes()
        self.cli("history", error="Cannot read package history")
        self.cli("remove", "example.hello")
        self.assertTrue(log.is_symlink())
        self.assertEqual(self.root.read_bytes(), root)

    def test_auto_resume_waits_for_newer_release_after_cleanup(self):
        app, rejected, _, requests = self.upgraded_hello()
        self.cli("auto-clean", "enable")
        self.reject_hello_update(app)
        self.assertFalse(rejected.exists())
        requests.clear()
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.assertIn("suspended until a release newer than 1.0.0-2", self.cli("auto-update", "status", app.name))
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-refresh", "check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertIn("Updated example.hello 1.0.0-3", self.cli("auto-update", "check"))
        self.assertIn("enabled", self.cli("auto-update", "status", app.name))
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 1)
        # A second rejected release raises the threshold again.
        self.reject_hello_update(app)
        self.assertIn("newer than 1.0.0-3", self.cli("auto-update", "status", app.name))
        requests.clear()
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))

    def test_auto_resume_does_not_override_manual_rollback(self):
        app, _, _, requests = self.upgraded_hello()
        self.cli("rollback", app.name)
        repo.publish(self.base, [repo.hello(self.base, 3)])
        requests.clear()
        self.cli("auto-update", "check")
        self.assertIn("disabled", self.cli("auto-update", "status", app.name))
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertFalse(any(path.startswith("/pool/") for path in requests))

    def test_auto_resume_accepts_new_version_with_lower_revision(self):
        app, _, _, _ = self.upgraded_hello()
        self.reject_hello_update(app)
        repo.publish(self.base, [self.fixture("hello", [], revision=1, version="1.1.0")])
        self.cli("auto-update", "check")
        self.assertIn("example.hello\t1.1.0-1", self.cli("list"))

    def test_auto_resume_renews_legacy_enrollment(self):
        self.allow_missing()
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/update-example.hello"
        config.write_bytes(config.read_bytes().replace(b"release 1.0.0-1\n", b""))
        self.assertIn("missing dependencies enabled", self.cli("auto-update", "status", "example.hello"))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        self.reject_hello_update(app)
        self.assertIn("newer than 1.0.0-2", self.cli("auto-update", "status", app.name))
        # Explicit re-enrollment supersedes the wait and replaces permission.
        self.cli("auto-update", "enable", app.name)
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertIn("missing dependencies disabled", self.cli("auto-update", "status", app.name))

    def test_auto_resume_disallows_manual_replacement(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        self.cli("install", repo.hello(self.base, 3))
        repo.publish(self.base, [repo.hello(self.base, 4)])
        requests.clear()
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.assertIn("1.0.0-3", self.cli("list"))
        self.assertIn("disabled", self.cli("auto-update", "status", app.name))

    def test_auto_resume_requires_original_source(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        repo.publish(self.base, [repo.hello(self.base, 3)])
        tls = self.base / "private/tls"
        url, replacement = self.tls_mirror(tls)
        self.cli("update", url, self.root, tls / "ca.pem")
        self.cli("auto-refresh", "enable")
        self.assertIn("disabled", self.cli("auto-update", "status", app.name))
        requests.clear()
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertFalse(any(path.startswith("/pool/") for path in requests + replacement))

    def test_auto_resume_rejects_mismatched_release_record(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        record = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/resume-example.hello"
        original = record.read_bytes()
        # A plausible but altered version must disagree with the enrollment.
        record.write_bytes(original.replace(b"1.0.0", b"1.0.1", 1))
        self.assertNotEqual(original, record.read_bytes())
        repo.publish(self.base, [self.fixture("hello", [], revision=1, version="1.1.0")])
        requests.clear()
        self.cli("auto-update", "check")
        self.assertIn("disabled", self.cli("auto-update", "status", app.name))
        self.assertFalse(any(path.startswith("/pool/") for path in requests))

    def test_auto_resume_respects_disable_and_damaged_state(self):
        app, _, _, requests = self.upgraded_hello()
        self.reject_hello_update(app)
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        repo.publish(self.base, [repo.hello(self.base, 3)])
        requests.clear()
        for name in ("resume-example.hello", "update-example.hello"):
            with self.subTest(name=name):
                path = config / name
                saved = path.read_bytes()
                path.write_bytes(saved[:-1])
                self.cli("auto-update", "check")
                self.assertIn("disabled", self.cli("auto-update", "status", app.name))
                path.write_bytes(saved)
        self.cli("auto-update", "disable", app.name)
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertFalse(any(path.startswith("/pool/") for path in requests))

    def test_auto_resume_keeps_suspension_after_bad_download(self):
        app, _, _, _ = self.upgraded_hello()
        self.reject_hello_update(app)
        release = repo.hello(self.base, 3)
        repo.publish(self.base, [release])
        pool = self.public / "pool" / (hashlib.sha256(release.read_bytes()).hexdigest() + ".srvpkg")
        pool.write_bytes(b"x" * release.stat().st_size)
        self.cli("auto-update", "check", error="hash mismatch")
        self.assertIn("newer than 1.0.0-2", self.cli("auto-update", "status", app.name))
        self.assertIn("1.0.0-1", self.cli("list"))
        shutil.copyfile(release, pool)
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-3", self.cli("list"))

    def test_auto_resume_preserves_missing_dependency_permission(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-clean", "enable")
        self.cli("auto-remove", "enable")
        self.reject_hello_update(app)
        self.assertFalse(reader.exists())
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=3)])
        self.cli("auto-update", "check")
        installed = self.cli("list")
        self.assertIn("example.hello\t1.0.0-3", installed)
        self.assertIn("example.reader\t1.0.0-1", installed)
        self.assertIn("missing dependencies enabled", self.cli("auto-update", "status", app.name))

    def test_auto_resume_recovers_coordinated_crash(self):
        requests = self.installed_crash_fixture(coordinated=True)
        self.cli("auto-rollback", "enable", "--coordinated", "--on-crash")
        self.cli("auto-clean", "enable")
        self.assertIn("restored", self.run_fixture().stderr)
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.publish_pair(3)
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-3"), 2)
        for name in ("example.hello", "example.postcard"):
            self.assertIn("enabled", self.cli("auto-update", "status", name))
            history = self.cli("history", name)
            self.assertIn(f"resume\t{name}\t1.0.0-3\tgroup", history)
            self.assertIn(f"auto-rollback\t{name}\t1.0.0-1", history)
        self.assertEqual(self.cli("history", "--failed").count("failed\tlaunch\t"), 1)

    def test_auto_resume_rechecks_consent_during_download(self):
        waiting, release = threading.Event(), threading.Event()

        def pause(path):
            if path.startswith("/pool/") and not waiting.is_set():
                waiting.set()
                release.wait(timeout=15)

        waiting.set()
        app, _, _, _ = self.upgraded_hello(pause)
        self.reject_hello_update(app)
        repo.publish(self.base, [repo.hello(self.base, 3)])
        waiting.clear()
        with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-update", "check"],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.assertTrue(waiting.wait(timeout=10))
                self.cli("auto-update", "disable", app.name)
            finally:
                release.set()
            _, stderr = proc.communicate(timeout=10)
            self.assertNotEqual(proc.returncode, 0, stderr)
            self.assertIn("disabled during download", stderr)
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_launch_rollback_ignores_manual_replacement(self):
        self.cli("auto-rollback", "enable")
        app, _, _, _ = self.upgraded_hello()
        self.cli("install", repo.hello(self.base, 3))
        active = (app / "active").read_text()
        (app / active.splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertNotIn("restored", self.broken_launch())
        self.assertEqual((app / "active").read_text(), active)

    def test_launch_rollback_checks_records_and_defers_to_writers(self):
        self.cli("auto-rollback", "enable")
        app, current, previous, _ = self.upgraded_hello()
        (current / "Contents/manifest.json").unlink()
        active = (app / "active").read_bytes()
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        for path in (config / "auto-rollback", config / "rollback-example.hello",
                     current / ".srvpkg-receipt", previous / ".srvpkg-receipt",
                     previous / "Contents/manifest.json"):
            with self.subTest(path=path):
                saved = path.read_bytes()
                path.write_bytes(b"damaged")
                self.assertNotIn("restored", self.broken_launch())
                self.assertEqual((app / "active").read_bytes(), active)
                path.write_bytes(saved)
        for path, mode in ((config / "lock", fcntl.LOCK_EX), (app.parent / ".install-lock", fcntl.LOCK_SH)):
            with path.open("r+b") as handle:
                fcntl.lockf(handle, mode)
                self.assertNotIn("restored", self.broken_launch())
                self.assertEqual((app / "active").read_bytes(), active)
        self.assertIn("restored", self.broken_launch())

    def test_launch_rollback_protects_new_dependents(self):
        self.cli("auto-rollback", "enable")
        app, current, _, _ = self.upgraded_hello()
        self.cli("install", repo.build_app(self.base, "postcard", 1, hello_revision=2))
        active = (app / "active").read_bytes()
        (current / "Contents/bin/hello").unlink()
        self.assertNotIn("restored", self.broken_launch())
        self.assertEqual((app / "active").read_bytes(), active)

    def test_launch_rollback_leaves_coordinated_updates_together(self):
        self.enroll_pair()
        self.cli("auto-rollback", "enable")
        self.publish_pair(2)
        self.cli("auto-update", "check")
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        markers = [store / app / "active" for app in ("example.hello", "example.postcard")]
        active = [path.read_text() for path in markers]
        (markers[1].parent / active[1].splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertNotIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual([path.read_text() for path in markers], active)

    def upgraded_pair(self):
        requests = self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        markers = [store / app / "active" for app in ("example.hello", "example.postcard")]
        return markers, requests

    def test_coordinated_rollback_requires_opt_in_and_suspends_both_updates(self):
        markers, requests = self.upgraded_pair()
        releases = [p.read_text().splitlines() for p in markers]
        (markers[1].parent / releases[1][0] / "Contents/bin/postcard").unlink()
        self.cli("auto-rollback", "enable", "--on-crash")
        self.assertIn("Coordinated rollback disabled", self.cli("auto-rollback", "status"))
        self.assertNotIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual([p.read_text().splitlines() for p in markers], releases)
        self.cli("auto-rollback", "enable", "--coordinated")
        self.assertIn("Coordinated rollback enabled", self.cli("auto-rollback", "status"))
        requests.clear()
        self.assertIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual(requests, [])
        for path, (_, previous) in zip(markers, releases):
            self.assertEqual(path.read_text(), previous + "\n\n")
            self.assertIn("suspended until a release newer than 1.0.0-2", self.cli("auto-update", "status", path.parent.name))
            self.cli("rollback", path.parent.name, error="No rollback")
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        self.cli("clean")
        for path, (failed, _) in zip(markers, releases):
            self.assertFalse((path.parent / failed).exists())

    def test_coordinated_rollback_checks_every_member_before_commit(self):
        markers, _ = self.upgraded_pair()
        self.cli("auto-rollback", "enable", "--coordinated")
        active = [p.read_bytes() for p in markers]
        current, previous = markers[0].read_text().splitlines()
        trigger = markers[1].parent / markers[1].read_text().splitlines()[0]
        (trigger / "Contents/manifest.json").unlink()
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        for path in (config / "rollback-example.hello",
                     markers[0].parent / current / ".srvpkg-receipt",
                     markers[0].parent / previous / ".srvpkg-receipt",
                     markers[0].parent / previous / "Contents/manifest.json"):
            with self.subTest(path=path):
                saved = path.read_bytes()
                path.write_bytes(b"damaged")
                self.assertNotIn("restored", self.broken_launch("example.postcard"))
                self.assertEqual([p.read_bytes() for p in markers], active)
                path.write_bytes(saved)
        blocker = markers[0].parent.parent / ".package-group.pending"
        blocker.mkdir()
        self.assertNotIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual([p.read_bytes() for p in markers], active)
        blocker.rmdir()
        self.assertIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)

    def test_coordinated_rollback_protects_new_dependents(self):
        markers, _ = self.upgraded_pair()
        self.cli("auto-rollback", "enable", "--coordinated")
        self.cli("install", self.fixture("reader", [("hello", 2)]))
        active = [p.read_bytes() for p in markers]
        trigger = markers[1].parent / markers[1].read_text().splitlines()[0]
        (trigger / "Contents/manifest.json").unlink()
        self.assertNotIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual([p.read_bytes() for p in markers], active)

    def update_with_dependency(self):
        requests = self.allow_missing()
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [])])
        self.cli("auto-update", "check")
        requests.clear()
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        return store / "example.hello", store / "example.reader", requests

    def test_new_dependency_rollback_keeps_install_until_separate_removal(self):
        app, reader, requests = self.update_with_dependency()
        current, previous = (app / "active").read_text().splitlines()
        added = (reader / "active").read_bytes()
        (app / current / "Contents/manifest.json").unlink()
        self.cli("auto-rollback", "enable", "--on-crash")
        self.assertNotIn("restored", self.broken_launch())
        self.cli("auto-rollback", "enable", "--coordinated")
        self.assertIn("restored", self.broken_launch())
        self.assertEqual((app / "active").read_text(), previous + "\n\n")
        self.assertEqual((reader / "active").read_bytes(), added)
        self.assertIn("suspended until a release newer than 1.0.0-2", self.cli("auto-update", "status", "example.hello"))
        self.cli("rollback", "example.hello", error="No rollback")
        self.assertIn("Would remove unused dependency example.reader", self.cli("auto-remove", "plan"))
        self.cli("auto-remove", "check", error="disabled")
        self.cli("auto-remove", "enable")
        self.assertIn("Removed unused dependency example.reader", self.cli("auto-remove", "check"))
        self.assertFalse((reader / "active").exists())
        self.assertIn("Removed 2 generation(s)", self.cli("clean"))
        self.assertEqual(requests, [])

    def test_new_dependency_rollback_rechecks_added_member(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-rollback", "enable", "--coordinated")
        # The first installation itself cannot trigger a rollback.
        entry = reader / (reader / "active").read_text().splitlines()[0] / "Contents/manifest.json"
        manifest = entry.read_bytes()
        entry.unlink()
        self.assertNotIn("restored", self.broken_launch("example.reader"))
        entry.write_bytes(manifest)
        active = (app / "active").read_bytes()
        (app / active.splitlines()[0].decode() / "Contents/manifest.json").unlink()
        config = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        for path in (config / "rollback-example.reader", entry.parents[1] / ".srvpkg-receipt",
                     reader / "active"):
            with self.subTest(path=path):
                saved = path.read_bytes()
                path.unlink()
                self.assertNotIn("restored", self.broken_launch())
                self.assertEqual((app / "active").read_bytes(), active)
                path.write_bytes(saved)
        self.assertIn("restored", self.broken_launch())

    def test_new_dependency_rollback_keeps_shared_transitive_install(self):
        self.allow_missing()
        self.cli("auto-rollback", "enable", "--coordinated")
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [("shared", 1)]), self.fixture("shared", [])])
        self.cli("auto-update", "check")
        self.cli("install", self.fixture("other", [("shared", 1)]))
        self.cli("auto-remove", "enable")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        (app / (app / "active").read_text().splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch())
        installed = self.cli("list")
        self.assertNotIn("example.reader", installed)
        self.assertIn("example.shared", installed)

    def reject_hello_update(self, app):
        self.cli("auto-rollback", "enable", "--coordinated")
        current, previous = (app / "active").read_text().splitlines()
        (app / current / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch())
        self.assertEqual((app / "active").read_text(), previous + "\n\n")

    def test_rollback_cleanup_runs_without_removal(self):
        app, reader, requests = self.update_with_dependency()
        current, previous = (app / "active").read_text().splitlines()
        added = (reader / "active").read_bytes()
        self.cli("auto-clean", "enable")
        self.reject_hello_update(app)
        self.assertFalse((app / current).exists())
        self.assertTrue((app / previous).is_dir())
        self.assertEqual((reader / "active").read_bytes(), added)
        self.assertIn("example.reader", self.cli("auto-remove", "plan"))
        self.assertIn("Would remove 0 generation(s)", self.cli("auto-clean", "plan"))
        self.assertEqual(requests, [])

    def test_rollback_cleanup_follows_removal_in_one_pass(self):
        app, reader, requests = self.update_with_dependency()
        current, previous = (app / "active").read_text().splitlines()
        self.cli("auto-remove", "enable")
        self.cli("auto-clean", "enable")
        self.reject_hello_update(app)
        self.assertFalse(reader.exists())
        self.assertFalse((app / current).exists())
        self.assertTrue((app / previous).is_dir())
        self.assertIn("Would remove 0 generation(s)", self.cli("auto-clean", "plan"))
        self.assertEqual(requests, [])

    def test_rollback_cleanup_skips_damaged_consent(self):
        app, current, previous, _ = self.upgraded_hello()
        self.cli("auto-clean", "enable")
        policy = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/auto-clean"
        policy.write_bytes(b"enabled")
        self.reject_hello_update(app)
        self.assertTrue(current.exists())
        self.assertTrue(previous.exists())
        self.assertIn("Would remove 1 generation(s)", self.cli("auto-clean", "plan"))

    def test_rollback_cleanup_failure_does_not_undo_recovery(self):
        app, current, previous, _ = self.upgraded_hello()
        self.cli("auto-clean", "enable")
        # Exceed the store's bounded directory traversal in the rejected release.
        deep = current / "deep"
        deep.joinpath(*(["dir"] * 12)).mkdir(parents=True)
        self.reject_hello_update(app)
        self.assertTrue(deep.exists())
        self.assertTrue(previous.exists())
        shutil.rmtree(deep)
        self.assertIn("Removed 1 generation(s)", self.cli("auto-clean", "check"))
        self.assertFalse(current.exists())

    def test_rollback_cleanup_skips_unsuccessful_recovery(self):
        app, current, previous, _ = self.upgraded_hello()
        self.cli("auto-clean", "enable")
        self.cli("auto-rollback", "enable")
        stage = app / "p-1-1.app"
        stage.mkdir()
        (current / "Contents/manifest.json").unlink()
        (previous / "Contents/manifest.json").unlink()
        self.assertNotIn("restored", self.broken_launch())
        self.assertTrue(stage.exists())
        self.assertTrue(current.exists())
        self.assertTrue(previous.exists())

    def test_rollback_cleanup_keeps_running_rejected_generation(self):
        app, current, previous, _ = self.upgraded_hello()
        executable = current / "sleep"
        shutil.copy2("/bin/sleep", executable)
        self.cli("auto-clean", "enable")
        with subprocess.Popen([executable, "60"]) as running:
            try:
                self.reject_hello_update(app)
                self.assertIsNone(running.poll())
                self.assertTrue(current.exists())
                self.assertIn("Kept 1 in use", self.cli("auto-clean", "plan"))
            finally:
                running.terminate()
        self.assertIn("Removed 1 generation(s)", self.cli("auto-clean", "check"))
        self.assertFalse(current.exists())
        self.assertTrue(previous.exists())

    def test_rollback_cleanup_reclaims_crashed_group(self):
        self.installed_crash_fixture(coordinated=True)
        self.cli("auto-rollback", "enable", "--coordinated", "--on-crash")
        self.cli("auto-clean", "enable")
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        apps = [store / name for name in ("example.hello", "example.postcard")]
        releases = [(app / "active").read_text().splitlines() for app in apps]
        self.assertEqual(self.run_fixture("--ordinary").returncode, 134)
        for app, (current, previous) in zip(apps, releases):
            self.assertTrue((app / current).exists())
            self.assertTrue((app / previous).exists())
        self.assertIn("restored", self.run_fixture().stderr)
        for app, (current, previous) in zip(apps, releases):
            self.assertFalse((app / current).exists())
            self.assertTrue((app / previous).exists())
            self.assertEqual((app / "active").read_text(), previous + "\n\n")

    def test_rollback_cleanup_manual_preserves_both_sides(self):
        app, current, previous, _ = self.upgraded_hello()
        unused = app / "p-1-1.app"
        unused.mkdir()
        self.cli("auto-clean", "enable")
        self.cli("rollback", "example.hello")
        self.assertFalse(unused.exists())
        self.assertTrue(current.exists())
        self.assertTrue(previous.exists())
        self.assertIn("1.0.0-2", self.cli("rollback", "example.hello"))

    def test_rollback_removal_is_offline_and_separate_from_cleanup(self):
        app, reader, requests = self.update_with_dependency()
        generation = reader / (reader / "active").read_text().splitlines()[0]
        self.cli("auto-remove", "enable")
        self.reject_hello_update(app)
        self.assertFalse((reader / "active").exists())
        self.assertTrue(generation.exists())
        self.assertIn("No unused", self.cli("auto-remove", "plan"))
        self.assertIn("Removed 2 generation(s)", self.cli("clean"))
        self.assertEqual(requests, [])

    def test_rollback_removal_requires_intact_consent(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-remove", "enable")
        policy = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/auto-remove"
        policy.write_bytes(b"enabled")
        self.reject_hello_update(app)
        self.assertTrue((reader / "active").exists())
        self.assertIn("example.reader", self.cli("auto-remove", "plan"))

    def test_rollback_removal_keeps_enrolled_dependencies(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-update", "enable", "example.reader")
        self.cli("auto-remove", "enable")
        self.reject_hello_update(app)
        self.assertTrue((reader / "active").exists())
        self.assertIn("enabled", self.cli("auto-update", "status", "example.reader"))

    def test_rollback_removal_defers_running_dependencies(self):
        app, reader, _ = self.update_with_dependency()
        executable = reader / (reader / "active").read_text().splitlines()[0] / "sleep"
        shutil.copy2("/bin/sleep", executable)
        self.cli("auto-remove", "enable")
        with subprocess.Popen([executable, "60"]) as running:
            try:
                self.reject_hello_update(app)
                self.assertTrue((reader / "active").exists())
                self.assertIsNone(running.poll())
            finally:
                running.terminate()
        self.assertIn("Removed unused dependency example.reader.", self.cli("auto-remove", "check"))

    def test_rollback_removal_failure_preserves_recovery(self):
        app, reader, _ = self.update_with_dependency()
        for rev in (1, 2):
            self.cli("install", self.fixture("other", [], revision=rev))
        other = app.parent / "example.other"
        previous = (other / "active").read_text().splitlines()[1]
        entry = other / previous / "Contents/manifest.json"
        saved = entry.read_bytes()
        entry.unlink()
        self.cli("auto-remove", "enable")
        self.reject_hello_update(app)
        self.assertTrue((reader / "active").exists())
        entry.write_bytes(saved)
        self.assertIn("Removed unused dependency example.reader.", self.cli("auto-remove", "check"))

    def test_rollback_removal_manual_preserves_rollback_pin(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-remove", "enable")
        self.cli("rollback", "example.hello")
        self.assertTrue((reader / "active").exists())
        self.assertIn("No unused", self.cli("auto-remove", "plan"))
        self.assertIn("1.0.0-2", self.cli("rollback", "example.hello"))

    def test_rollback_removal_retries_after_interrupted_publication(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("auto-rollback", "enable", "--coordinated")
        self.cli("auto-remove", "enable")
        self.cli("auto-clean", "enable")
        current, previous = (app / "active").read_text().splitlines()
        # Stop the per-app marker flush after the group rename commits.
        blocker = app / (".active-" + previous)
        blocker.mkdir()
        (app / current / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch())
        self.assertTrue((app.parent / ".package-group").exists())
        self.assertTrue((reader / "active").exists())
        self.assertTrue((app / current).exists())
        self.assertTrue((app / previous).exists())
        self.assertIn("example.hello\t1.0.0-1", self.cli("list"))
        blocker.rmdir()
        self.assertIn("Removed unused dependency example.reader.", self.cli("auto-remove", "check"))
        self.assertFalse((app / current).exists())
        self.assertFalse(reader.exists())
        self.assertEqual((app / "active").read_text(), previous + "\n\n")

    def test_rollback_removal_sweeps_unused_chain_after_single_rollback(self):
        self.install_chain()
        self.cli("remove", "example.both")
        for revision in (1, 2):
            self.cli("install", self.fixture("other", [], revision=revision))
        self.cli("auto-remove", "enable")
        result = self.cli("rollback", "example.other")
        self.assertEqual(result.count("Removed unused dependency"), 3)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 1)

    def test_rollback_removal_runs_only_after_successful_group_switch(self):
        repo.publish(self.base, [self.fixture("extra", []), self.fixture("holder", [("extra", 1)])])
        self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        self.cli("install", "--repo", "example.holder")
        self.cli("remove", "example.holder")
        self.cli("auto-remove", "enable")
        self.cli("rollback", "example.hello", error="dependency")
        self.assertIn("example.extra", self.cli("list"))
        result = self.cli("rollback", "--group", "example.hello", "example.postcard")
        self.assertIn("Removed unused dependency example.extra.", result)
        self.assertNotIn("example.extra", self.cli("list"))

    def test_new_dependency_rollback_restores_multiple_upgrades(self):
        self.enroll_pair()
        self.cli("auto-update", "enable", "example.postcard", "--install-missing")
        self.cli("auto-rollback", "enable", "--coordinated")
        repo.publish(self.base, [repo.hello(self.base, 2), self.fixture("reader", []),
                                 self.fixture("postcard", [("hello", 2), ("reader", 1)], revision=2)])
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.postcard"
        (app / (app / "active").read_text().splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual(self.cli("list").count("1.0.0-1"), 3)
        self.assertIn("example.reader", self.cli("auto-remove", "plan"))

    def test_new_dependency_rollback_respects_pin_from_new_package(self):
        self.enroll_pair()
        self.cli("auto-update", "enable", "example.postcard", "--install-missing")
        self.cli("auto-rollback", "enable", "--coordinated")
        # Reader would remain active and still require the rejected Hello.
        repo.publish(self.base, [repo.hello(self.base, 2), self.fixture("reader", [("hello", 2)]),
                                 self.fixture("postcard", [("reader", 1)], revision=2)])
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        markers = [store / ("example." + name) / "active" for name in ("hello", "postcard", "reader")]
        active = [p.read_text() for p in markers]
        (markers[1].parent / active[1].splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertNotIn("restored", self.broken_launch("example.postcard"))
        self.assertEqual([p.read_text() for p in markers], active)

    def test_new_dependency_rollback_respects_explicit_install(self):
        app, reader, _ = self.update_with_dependency()
        self.cli("install", "--repo", "example.reader")
        self.cli("auto-rollback", "enable", "--coordinated")
        self.cli("auto-remove", "enable")
        (app / (app / "active").read_text().splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch())
        self.assertIn("No unused", self.cli("auto-remove", "check"))
        self.assertTrue((reader / "active").exists())

    def test_new_dependency_rollback_replays_one_restored_marker(self):
        app, reader, _ = self.update_with_dependency()
        current, previous = (app / "active").read_bytes().splitlines()
        added = (reader / "active").read_bytes()
        record = struct.pack("<I64s40s40s", 0x80000001, b"example.hello", previous, current)
        journal = app.parent / ".package-group"
        journal.write_bytes(record.ljust(4 + 16 * 144, b"\0"))
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        self.cli("clean")
        self.assertFalse(journal.exists())
        self.assertEqual((app / "active").read_bytes(), previous + b"\n\n")
        self.assertEqual((reader / "active").read_bytes(), added)

    def test_coordinated_rollback_restores_whole_chain_only(self):
        repo.publish(self.base, [self.fixture("reader", [("postcard", 1)]),
                                 self.fixture("other", [])])
        self.enroll_pair()
        for app in ("example.reader", "example.other"):
            self.cli("install", "--repo", app)
            self.cli("auto-update", "enable", app)
        self.publish_pair(2)
        repo.publish(self.base, [self.fixture("reader", [("postcard", 2)], revision=2),
                                 self.fixture("other", [], revision=2)])
        self.cli("auto-rollback", "enable", "--coordinated")
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 4)
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        (app / (app / "active").read_text().splitlines()[0] / "Contents/manifest.json").unlink()
        self.assertIn("restored", self.broken_launch())
        installed = self.cli("list")
        self.assertEqual(installed.count("1.0.0-1"), 3)
        self.assertIn("example.other\t1.0.0-2", installed)
        self.assertIn("enabled", self.cli("auto-update", "status", "example.other"))

    def test_coordinated_rollback_rechecks_consent_after_crash(self):
        requests = self.installed_crash_fixture(coordinated=True)
        self.crash_while(lambda: self.cli("auto-rollback", "enable", "--on-crash"),
                         "--coordinated")
        self.cli("auto-rollback", "enable", "--coordinated", "--on-crash")
        self.assertEqual(self.run_fixture("--ordinary").returncode, 134)
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        result = self.run_fixture()
        self.assertEqual(result.returncode, 134)
        self.assertIn("restored previous", result.stderr)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        self.assertEqual(requests, [])

    def test_coordinated_rollback_respects_replacement_of_another_member(self):
        self.installed_crash_fixture(coordinated=True)
        # A standalone Postcard no longer pins Hello. Its manual replacement
        # while Hello is running must still invalidate the entire transaction.
        replacement = repo.build_app(self.base, "postcard", 3, standalone=True)
        self.crash_while(lambda: self.cli("install", replacement), "--coordinated")
        installed = self.cli("list")
        self.assertIn("example.hello\t1.0.0-2", installed)
        self.assertIn("example.postcard\t1.0.0-3", installed)

    def test_coordinated_rollback_finishes_interrupted_restore(self):
        markers, _ = self.upgraded_pair()
        # The restore bit keeps the failed generations out of rollback history.
        record = struct.pack("<I", 0x80000002)
        restored = []
        for path in markers:
            current, previous = path.read_bytes().splitlines()
            record += struct.pack("64s40s40s", path.parent.name.encode(), previous, current)
            restored.append(previous + b"\n\n")
        journal = markers[0].parent.parent / ".package-group"
        journal.write_bytes(record.ljust(4 + 16 * 144, b"\0"))
        markers[0].write_bytes(restored[0])
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        self.cli("clean")
        self.assertFalse(journal.exists())
        self.assertEqual([p.read_bytes() for p in markers], restored)

    def test_dependency_update_and_group_rollback(self):
        requests = self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 2)
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        self.publish_pair(3)
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-3"), 2)
        self.cli("rollback", "example.postcard", error="dependency")
        self.cli("rollback", "--group", "example.hello", "example.hello", error="conflicts")
        self.assertEqual(self.cli("list").count("1.0.0-3"), 2)
        self.cli("clean")
        self.cli("rollback", "--group", "example.postcard", "example.hello")
        for name in ("hello", "postcard"):
            self.assertIn("disabled", self.cli("auto-update", "status", "example." + name))
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)

    def test_dependency_group_rejects_damage_and_failed_commit(self):
        self.enroll_pair()
        postcard = self.publish_pair(2)
        pool = self.public / "pool" / (hashlib.sha256(postcard.read_bytes()).hexdigest() + ".srvpkg")
        pool.write_bytes(b"x" * postcard.stat().st_size)
        self.cli("auto-update", "check", error="hash mismatch")
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        shutil.copyfile(postcard, pool)
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        blocker = store / ".package-group.pending"
        blocker.mkdir()
        self.cli("auto-update", "check", error="storage")
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)
        blocker.rmdir()
        self.cli("clean")
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)

    def test_dependency_group_finishes_interrupted_publication(self):
        self.enroll_pair()
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        names = ("example.hello", "example.postcard")
        markers = [store / name / "active" for name in names]
        old = markers[1].read_bytes()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        new = markers[1].read_bytes()
        # Simulate a stop after committing the group and writing one marker.
        record = struct.pack("<I", 2)
        for name, path in zip(names, markers):
            record += struct.pack("64s40s40s", name.encode(), *path.read_bytes().splitlines())
        journal = store / ".package-group"
        journal.write_bytes(record.ljust(4 + 16 * 144, b"\0"))
        markers[1].write_bytes(old)
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        self.cli("clean")
        self.assertFalse(journal.exists())
        self.assertEqual(markers[1].read_bytes(), new)
        self.cli("rollback", "--group", *names)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)

    def test_shared_dependency_requires_every_pin_to_be_satisfied(self):
        repo.publish(self.base, [self.fixture("reader", [("hello", 1)])])
        requests = self.enroll_pair()
        self.cli("install", "--repo", "example.reader")
        self.publish_pair(2)
        repo.publish(self.base, [self.fixture("reader", [("hello", 2)], revision=2)])
        requests.clear()
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 2)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 3)
        self.cli("auto-update", "enable", "example.reader")
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 3)
        self.cli("rollback", "--group", "example.hello", "example.postcard", error="dependency")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 3)

    def test_dependency_update_rejects_cycles_then_moves_a_chain(self):
        repo.publish(self.base, [self.fixture("reader", [("hello", 1)]),
                                 self.fixture("shelf", [("reader", 1)])])
        self.installed_mirror()
        self.cli("install", "--repo", "example.shelf")
        self.cli("auto-refresh", "enable")
        apps = ["example.shelf", "example.reader", "example.hello"]
        for app in apps:
            self.cli("auto-update", "enable", app)
        repo.publish(self.base, [self.fixture("hello", [("shelf", 2)], revision=2),
                                 self.fixture("reader", [("hello", 2)], revision=2),
                                 self.fixture("shelf", [("reader", 2)], revision=2)])
        self.cli("auto-update", "check", error="dependency")
        self.assertEqual(self.cli("list").count("1.0.0-1"), 3)
        repo.publish(self.base, [repo.hello(self.base, 3),
                                 self.fixture("reader", [("hello", 3)], revision=3),
                                 self.fixture("shelf", [("reader", 3)], revision=3)])
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-3"), 3)
        self.cli("rollback", "--group", *apps)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 3)

    def test_dependency_group_rechecks_consent_after_last_download(self):
        waiting = threading.Event()
        release = threading.Event()
        armed = threading.Event()
        downloads = []

        def pause(path):
            if armed.is_set() and path.startswith("/pool/"):
                downloads.append(path)
                if len(downloads) == 2:
                    waiting.set()
                    release.wait(timeout=12)

        self.enroll_pair(pause)
        self.publish_pair(2)
        armed.set()
        with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-update", "check"],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                self.assertTrue(waiting.wait(timeout=6))
                self.cli("auto-update", "disable", "example.hello")
            finally:
                release.set()
            _, stderr = proc.communicate(timeout=6)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("disabled during download", stderr)
        self.assertEqual(self.cli("list").count("1.0.0-1"), 2)

    def test_automatic_updates_require_consent_and_respect_rollback(self):
        url, requests = self.installed_mirror()
        app = "example.hello"
        self.cli("auto-update", "enable", app, error="catalog refresh")
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.missing", error="not active")
        self.cli("auto-update", "disable", "../active", error="Invalid package ID")
        repo.publish(self.base, [repo.hello(self.base, 2), repo.build_app(self.base, "postcard", 1)])
        requests.clear()
        self.cli("auto-update", "check")
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("auto-update", "enable", app)
        self.cli("auto-refresh", "check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.assertIn("Updated example.hello 1.0.0-2", self.cli("auto-update", "check"))
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 1)
        self.assertNotIn("postcard", self.cli("list"))
        self.assertIn("enabled", self.cli("auto-update", "status", app))
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-3", self.cli("list"))
        self.cli("rollback", app)
        self.assertIn("disabled", self.cli("auto-update", "status", app))
        requests.clear()
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertFalse(any(path.startswith("/pool/") for path in requests))
        self.cli("auto-update", "enable", app)
        self.cli("auto-refresh", "disable")
        self.cli("auto-update", "check", error="disabled")
        self.cli("update", url.replace("127.0.0.1", "localhost"), self.root, self.base / "private/tls/ca.pem")
        self.cli("auto-refresh", "enable")
        self.assertIn("disabled", self.cli("auto-update", "status", app))

    def test_automatic_updates_preserve_active_on_failures(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.installed_mirror()
        self.cli("install", "--repo", "example.postcard")
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        archive = repo.hello(self.base, 2)
        repo.publish(self.base, [archive])
        pool = self.public / "pool" / (hashlib.sha256(archive.read_bytes()).hexdigest() + ".srvpkg")
        pool.write_bytes(b"x" * archive.stat().st_size)
        self.cli("auto-update", "check", error="hash mismatch")
        shutil.copyfile(archive, pool)
        self.cli("auto-update", "check", error="exact package dependency")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("remove", "example.postcard")
        (self.metadata / "targets.json").write_bytes(b"{}")
        self.cli("auto-update", "check", error="mismatch")
        self.assertIn("1.0.0-1", self.cli("list"))
        repo.publish(self.base, [])
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))

    def test_automatic_updates_reject_another_trusted_publisher(self):
        self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        other = self.base / "other"
        repo.initialize(other)
        self.cli("trust", other / "private/publisher.hex", "Second publisher")
        shutil.copyfile(other / "private/publisher.pub", self.base / "private/publisher.pub")
        repo.publish(self.base, [repo.hello(other, 2)])
        self.cli("auto-update", "check", error="publisher changed")
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_automatic_updates_keep_independent_apps_separate(self):
        url, requests = self.ca_channel()
        repo.publish(self.base, [self.fixture("reader", [])])
        self.cli("update", url, self.root)
        self.trust()
        self.cli("auto-refresh", "enable")
        for app in ("example.hello", "example.reader"):
            self.cli("install", "--repo", app)
            self.cli("auto-update", "enable", app)
        # Hello now needs a new package. Reader can still upgrade on its own.
        missing = self.fixture("missing", [])
        repo.publish(self.base, [missing, self.fixture("hello", [("missing", 1)], revision=2),
                                 self.fixture("reader", [], revision=2)])
        requests.clear()
        self.cli("auto-update", "check", error="exact package dependency")
        installed = self.cli("list")
        self.assertIn("example.hello\t1.0.0-1", installed)
        self.assertIn("example.reader\t1.0.0-2", installed)
        self.assertNotIn("example.missing", installed)
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 2)
        self.assertFalse(any(path.startswith("/trust/") for path in requests))

    def test_automatic_updates_reject_changed_application(self):
        self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        repo.publish(self.base, [self.fixture("hello", [], revision=2, application="example.other")])
        self.cli("auto-update", "check", error="Application ID changed")
        self.assertIn("example.hello\t1.0.0-1", self.cli("list"))

    def test_automatic_updates_yield_to_manual_changes(self):
        waiting = threading.Event()
        release = threading.Event()

        def pause(path):
            if path.startswith("/pool/") and not waiting.is_set():
                waiting.set()
                release.wait(timeout=12)

        waiting.set()
        self.installed_mirror(before_get=pause)
        self.cli("auto-refresh", "enable")
        app = "example.hello"
        self.cli("install", repo.hello(self.base, 2))
        repo.publish(self.base, [repo.hello(self.base, 3)])
        for action in ("disable", "rollback", "replace", "remove"):
            self.cli("auto-update", "enable", app)
            waiting.clear()
            release.clear()
            with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-update", "check"],
                                  env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                try:
                    self.assertTrue(waiting.wait(timeout=5))
                    self.assertIn("1.0.0-3", self.cli("search", "hello"))
                    if action == "disable":
                        self.cli("auto-update", "disable", app)
                    elif action == "replace":
                        self.cli("install", self.base / "hello-1.0.0-2.srvpkg")
                    else:
                        self.cli(action, app)
                finally:
                    release.set()
                _, stderr = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode, 0, stderr)
                self.assertIn("disabled during download" if action == "disable" else "conflicts", stderr)
            self.assertIn("disabled", self.cli("auto-update", "status", app))
            self.assertNotIn("1.0.0-3", self.cli("list"))
        self.assertIn("No installed", self.cli("list"))

    def test_automatic_catalog_refresh_is_metadata_only(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls)
        self.cli("update", self.origin, self.root)
        self.cli("auto-refresh", "enable", error="requires HTTPS")
        self.cli("update", url, self.root, tls / "ca.pem")
        requests.clear()
        self.cli("auto-refresh", "check", error="disabled")
        self.assertIn("disabled", self.cli("auto-refresh", "status"))
        self.assertEqual(requests, [])
        self.cli("auto-refresh", "enable")
        self.assertIn("enabled", self.cli("auto-refresh", "status"))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-refresh", "check")
        self.assertEqual(requests, ["/metadata/timestamp.json", "/metadata/snapshot.json",
                                    "/metadata/targets.json"])
        self.assertIn("1.0.0-2", self.cli("search", "hello"))
        self.assertIn("No installed", self.cli("list"))
        active = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/active"
        stamp = active.stat().st_ino
        self.cli("auto-refresh", "check")
        self.assertEqual(active.stat().st_ino, stamp)
        before = active.read_bytes()
        (self.metadata / "targets.json").write_bytes(b"{}")
        self.cli("auto-refresh", "check", error="mismatch")
        self.assertEqual(active.read_bytes(), before)
        self.assertIn("1.0.0-2", self.cli("search", "hello"))
        repo.publish(self.base, [])
        self.cli("update", url.replace("127.0.0.1", "localhost"), self.root, tls / "ca.pem")
        self.assertIn("disabled", self.cli("auto-refresh", "status"))
        self.cli("auto-refresh", "check", error="disabled")

    def test_catalog_uses_system_trust_without_refreshing_it(self):
        url, requests = self.ca_channel()
        self.cli("update", url, self.root)
        self.cli("auto-refresh", "enable")
        previous = self.record.read_bytes()
        repo.ca_publish(self.base, self.ca)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        requests.clear()
        self.cli("auto-refresh", "check")
        self.assertIn("1.0.0-2", self.cli("search", "hello"))
        self.assertEqual(self.record.read_bytes(), previous)
        self.assertFalse(any(path.startswith("/trust/") for path in requests))
        self.assertIn("Activated system CA generation 2", self.cli("update"))
        self.assertIn("enabled", self.cli("auto-refresh", "status"))
        self.cli("update", url, self.root, self.ca)
        requests.clear()
        self.cli("auto-refresh", "check", error="disabled")
        self.assertEqual(requests, [])

    def test_automatic_catalog_yields_to_foreground_changes(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        waiting = threading.Event()
        release = threading.Event()

        def pause(path):
            if path == "/metadata/targets.json" and not waiting.is_set():
                waiting.set()
                release.wait(timeout=12)

        url, _ = self.tls_mirror(tls, before_get=pause)
        waiting.set()
        self.cli("update", url, self.root, tls / "ca.pem")
        self.cli("auto-refresh", "enable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        for action, failure in [("disable", "settings changed"), ("update", "Catalog changed")]:
            waiting.clear()
            release.clear()
            with subprocess.Popen([repo.OS / "build/tools/srvpkg-host", "auto-refresh", "check"],
                                  env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                try:
                    self.assertTrue(waiting.wait(timeout=5))
                    self.assertIn("1.0.0-1", self.cli("search", "hello"))
                    if action == "disable":
                        self.cli("auto-refresh", "disable")
                    else:
                        self.cli("update")
                finally:
                    release.set()
                _, stderr = proc.communicate(timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(failure, stderr)
            if action == "disable":
                self.assertIn("1.0.0-1", self.cli("search", "hello"))
                self.cli("auto-refresh", "enable")
        self.assertIn("1.0.0-2", self.cli("search", "hello"))

    def test_https_refresh_and_install(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        ca = tls / "ca.pem"
        self.cli("update", self.origin, self.root)
        self.trust()
        for version, host in [(ssl.TLSVersion.TLSv1_2, "127.0.0.1"), (ssl.TLSVersion.TLSv1_3, "localhost")]:
            with self.subTest(version=version):
                url, requests = self.tls_mirror(tls, version)
                url = url.replace("127.0.0.1", host)
                self.cli("update", url, self.root, ca)
                self.assertEqual(requests, ["/metadata/timestamp.json", "/metadata/snapshot.json",
                                            "/metadata/targets.json"])
                self.assertIn(url, self.cli("source"))
                self.assertIn(hashlib.sha256(ca.read_bytes()).hexdigest(), self.cli("source"))
                self.cli("update", self.origin, self.root, error="downgrade")
                self.cli("update", url, self.root, error="CA certificate")
                out = self.base / ("hello-" + host)
                self.cli("download", "example.hello", out)
                self.assertEqual(out.read_bytes(), self.first.read_bytes())
        ca.unlink()
        self.cli("update")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("example.hello", self.cli("list"))

    def test_https_rejects_untrusted_peers_before_http(self):
        self.cli("update", self.origin, self.root)
        other = self.base / "private/other"
        mirror_tls.initialize(other)
        for case, settings in [("untrusted", {}), ("expired", {"days": -1}),
                               ("name", {"addresses": (), "hostname": "elsewhere.test"})]:
            with self.subTest(case=case):
                directory = self.base / "private" / case
                mirror_tls.initialize(directory, **settings)
                url, requests = self.tls_mirror(directory)
                ca = other / "ca.pem" if case == "untrusted" else directory / "ca.pem"
                self.cli("update", url, self.root, ca, error="TLS handshake")
                self.assertEqual(requests, [])
                self.assertIn(self.origin, self.cli("source"))

    def ca_channel(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        other = self.base / "private/other"
        mirror_tls.initialize(other)
        url, requests = self.tls_mirror(tls)
        self.ca = tls / "ca.pem"
        self.other = other / "ca.pem"
        self.bundle = self.base / "roots.pem"
        self.bundle.write_bytes(self.ca.read_bytes() + self.other.read_bytes())
        repo.initialize_keys(self.base / "private/ca", repo.ROLES)
        repo.ca_publish(self.base, self.bundle)
        self.policy = repo.ca_config(self.base, url)
        self.store = self.base / "ca-store"
        self.record = self.store / "active"
        self.env.update(SSL_CERT_FILE=str(self.ca), SRVPKG_TEST_CA_POLICY=str(self.policy),
                        SRVPKG_TEST_CA_STORE=str(self.store))
        return url, requests

    def test_automatic_ca_updates_shared_and_isolated(self):
        url, requests = self.ca_channel()
        alternate, _ = self.tls_mirror(self.other.parent)
        self.assertIn("Activated system CA generation 1", self.cli("update", alternate, self.root))
        self.assertTrue(self.record.read_bytes().endswith(self.bundle.read_bytes()))
        first = self.env.copy()
        self.switch_profile()
        requests.clear()
        self.cli("update", url, self.root)
        self.assertFalse(any(path.startswith("/trust/pool/") for path in requests))
        repo.ca_publish(self.base, self.ca)
        self.assertIn("Activated system CA generation 2", self.cli("update"))
        self.env = first
        self.cli("download", "example.hello", self.base / "failed", error="TLS handshake")
        requests.clear()
        self.cli("update", alternate, self.root, self.other)
        self.cli("update")
        self.assertEqual(requests, [])

    def test_ca_renewal_reuses_verified_bytes(self):
        url, requests = self.ca_channel()
        self.cli("update", url, self.root)
        repo.ca_publish(self.base, self.bundle)
        requests.clear()
        self.assertIn("Activated system CA generation 2", self.cli("update"))
        self.assertFalse(any(path.startswith("/trust/pool/") for path in requests))
        self.record.unlink()
        self.cli("download", "example.hello", self.base / "failed", error="Run srvpkg update")

    def test_delegation_blocked_for_ca_channel(self):
        url, requests = self.ca_channel()
        self.cli("update", url, self.root)
        saved = self.record.read_bytes()
        state = self.base / "private/ca"
        repo.generate_key(state, "extras")
        for role, data in repo.sign_metadata(state, 2, {}, None, []):
            (self.public / "trust/metadata" / f"{role}.json").write_bytes(data)
        self.cli("update", error="snapshot")
        self.assertNotIn("/trust/metadata/extras.json", requests)
        self.assertEqual(self.record.read_bytes(), saved)

    def test_ca_bad_updates_preserve_prior_generation(self):
        url, requests = self.ca_channel()
        self.cli("update", url, self.root)
        saved = self.record.read_bytes()
        trust = self.public / "trust"
        metadata = trust / "metadata"
        old = {p.name: p.read_bytes() for p in metadata.iterdir()}
        self.store.joinpath("pending").write_bytes(b"interrupted")
        repo.ca_publish(self.base, self.other)
        self.cli("update", error="cannot confirm")
        self.assertEqual(saved, self.record.read_bytes())
        repo.ca_publish(self.base, self.ca)
        pem = trust / "pool" / (hashlib.sha256(self.ca.read_bytes()).hexdigest() + ".pem")
        pem.write_bytes(b"X" + self.ca.read_bytes()[1:])
        self.cli("update", error="digest")
        self.assertEqual(saved, self.record.read_bytes())
        pem.write_bytes(self.ca.read_bytes())
        self.cli("update")
        saved = self.record.read_bytes()
        self.assertFalse(self.store.joinpath("pending").exists())
        for name, data in old.items():
            (metadata / name).write_bytes(data)
        self.cli("update", error="CA rollback")
        repo.ca_publish(self.base, self.bundle, datetime.now(timezone.utc) - timedelta(days=2))
        self.cli("update", error="expired timestamp")
        for path in self.metadata.glob("*.json"):
            shutil.copyfile(path, metadata / path.name)
        self.cli("update", error="timestamp")
        self.assertEqual(saved, self.record.read_bytes())
        self.record.write_bytes(saved[:-1] + b"x")
        requests.clear()
        self.cli("update", error="stored CA update")
        self.cli("download", "example.hello", self.base / "failed", error="stored CA update")
        self.assertEqual(requests, [])

    def test_ca_publisher_and_image_policy(self):
        url, requests = self.ca_channel()
        for bad in [self.origin, url + "/path", "https://bad..name", "https://localhost:65536"]:
            with self.assertRaises(ValueError):
                repo.ca_config(self.base, bad)
        for path in [self.ca.with_name("server-key.pem"), self.ca.with_name("server.pem")]:
            with self.assertRaises(ValueError):
                repo.ca_publish(self.base, path)
        self.policy.write_bytes(self.policy.read_bytes().replace(b"\n1\n", b"\n2\n"))
        self.cli("update", url, self.root, error="CA rollback")
        self.assertFalse(self.record.exists())
        requests.clear()
        self.policy.write_bytes(self.policy.read_bytes().replace(b"https:", b"http:"))
        self.cli("update", url, self.root, error="CA update policy")
        self.assertEqual(requests, [])

    def test_system_ca_refresh_and_rotation(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls)
        system = self.base / "system.pem"
        self.env["SSL_CERT_FILE"] = str(system)
        public = (repo.OS / "initramfs/etc/ssl/certs/ca-certificates.crt").read_bytes()
        ca = (tls / "ca.pem").read_bytes()
        self.cli("update", url, self.root, error="system CA bundle")
        system.write_bytes(public)
        self.cli("update", url, self.root, error="TLS handshake")
        self.assertEqual(requests, [])

        system.write_bytes(public + ca)
        self.cli("update", url, self.root)
        self.assertIn("System CA bundle:", self.cli("source"))
        active = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/active"
        cached = active.read_bytes()
        self.assertNotIn(b"BEGIN CERTIFICATE", cached)
        self.assertTrue(cached.endswith(b"system-ca\n"))
        self.cli("update", self.origin, self.root, error="downgrade")
        self.trust()
        self.cli("plan", "example.hello")
        self.cli("download", "example.hello", self.base / "hello.srvpkg")
        requests.clear()
        system.write_bytes(public)
        self.cli("update", error="TLS handshake")
        self.cli("install", "--repo", "example.hello", error="TLS handshake")
        for bad in [b"invalid", ca + b"\x00", ca + b"PRIVATE KEY", ca * 1500]:
            system.write_bytes(bad)
            self.cli("update", error="system CA bundle")
        system.unlink()
        self.cli("download", "example.hello", self.base / "failed", error="system CA bundle")
        self.assertIn("example.hello", self.cli("search", "Hello"))
        self.assertEqual(requests, [])
        self.assertEqual(cached, active.read_bytes())
        system.write_bytes(public + ca)
        self.cli("update")
        self.cli("install", "--repo", "example.hello")

    def test_explicit_and_system_trust_stay_separate(self):
        tls = self.base / "private/tls"
        other = self.base / "private/other"
        mirror_tls.initialize(tls)
        mirror_tls.initialize(other)
        url, requests = self.tls_mirror(tls)
        self.env["SSL_CERT_FILE"] = str(tls / "ca.pem")
        self.cli("update", url, self.root, other / "ca.pem", error="TLS handshake")
        self.assertEqual(requests, [])
        self.cli("update", url, self.root, tls / "ca.pem")
        self.cli("update", url, self.root, error="--system-ca")
        self.env["SSL_CERT_FILE"] = str(other / "ca.pem")
        self.cli("update", url, self.root, "--system-ca", error="TLS handshake")
        self.assertIn("CA file SHA-256:", self.cli("source"))
        self.cli("update")
        self.env["SSL_CERT_FILE"] = str(tls / "ca.pem")
        self.cli("update", url, self.root, "--system-ca")
        self.assertIn("System CA bundle:", self.cli("source"))
        self.cli("update", url, self.root, tls / "ca.pem")
        self.assertIn("CA file SHA-256:", self.cli("source"))

    def test_https_requires_valid_origin_and_public_ca(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls)
        self.env["SSL_CERT_FILE"] = str(self.base / "missing")
        self.cli("update", url, self.root, error="system CA bundle")
        self.cli("update", url, self.root, tls / "server-key.pem", error="public PEM")
        self.cli("update", self.origin, self.root, tls / "ca.pem", error="only for HTTPS")
        for bad in (url + "/", url + "?query", url.replace("//", "//name@"),
                    "https://", "https://bad..name:443", "https://localhost:65536"):
            self.cli("update", bad, self.root, tls / "ca.pem", error="without a path")
        self.assertEqual(requests, [])

    def fixture(self, name, dependencies, revision=1, application=None, version="1.0.0"):
        """Sign a minimal package with exact dependencies or revision ranges."""
        folder = self.base / f"{name}-{revision}"
        bundle = folder / "payload/apps/Test.app/Contents"
        (bundle / "bin").mkdir(parents=True)
        shutil.copyfile(repo.OS / "build/examples/hello-bundle/hello.elf", bundle / "bin/hello")
        (bundle / "bin/hello").chmod(0o755)
        app = json.loads((repo.OS / "examples/hello-bundle/manifest.json").read_text())
        app["id"] = application or "example." + name
        app["version"] = version
        (bundle / "manifest.json").write_text(json.dumps(app))
        recipe = json.loads((repo.HERE / "packages/hello/recipe.json").read_text())
        recipe.update(id="example." + name, revision=revision, version=version,
                      applications=[{"id": app["id"], "path": "apps/Test.app"}],
                      requires=[{"id": "example." + dep, "version": "1.0.0", "revision": rev,
                                 **({"before_version": "1.0.0", "before_revision": end[0]} if end else {})}
                                for dep, rev, *end in dependencies])
        (folder / "recipe.json").write_text(json.dumps(recipe))
        out = folder / "test.srvpkg"
        repo.package_tool("pack", folder / "recipe.json", folder / "payload", "-o", out,
                          "--sign-key", self.base / "private/publisher.pem")
        return out

    def test_ranges_accept_updates_and_enforce_upper_bound(self):
        card = repo.build_app(self.base, "postcard", 1, hello_before=3)
        repo.publish(self.base, [card], strict=True)
        self.cli("update", self.origin, self.root)
        self.trust()
        self.cli("install", "--repo", "example.postcard")
        self.cli("mark", "manual", "example.hello")
        self.cli("mark", "auto", "example.hello")
        requirement = "example.hello >=1.0.0-1 <1.0.0-3"
        self.assertIn(requirement, self.cli("inspect", card))
        self.assertIn(requirement, self.cli("show", "example.postcard"))
        self.assertIn(requirement, self.cli("why", "example.hello"))
        root = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        for name, version in (("example.hello", 1), ("example.postcard", 2)):
            app = root / name
            receipt = app / (app / "active").read_text().splitlines()[0] / ".srvpkg-receipt"
            self.assertTrue(receipt.read_bytes().startswith(f"SRVPKG-RECEIPT-{version}\n".encode()))
        repo.publish(self.base, [repo.hello(self.base, 2)], strict=True)
        self.cli("update")
        self.cli("upgrade", "example.hello")
        self.cli("check")
        third = repo.hello(self.base, 3)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            repo.publish(self.base, [third], strict=True)
        self.cli("install", third, error="dependency")
        self.cli("rollback", "example.hello")
        self.cli("check")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.cli("remove", "example.hello", error="dependency")

    def test_ranges_shared_dependency_intersection(self):
        self.trust()
        self.cli("install", self.first)
        left = self.fixture("left", [("hello", 1, 4)])
        right = self.fixture("right", [("hello", 2)])
        both = self.fixture("both", [("left", 1), ("right", 1)])
        repo.publish(self.base, [left, right, both, repo.hello(self.base, 2)], strict=True)
        self.cli("update", self.origin, self.root)
        self.assertIn("Keep example.hello 1.0.0-1", self.cli("plan", "example.left"))
        plan = self.cli("plan", "example.both")
        self.assertEqual(plan.count("Install example.hello 1.0.0-2"), 1)
        self.assertLess(plan.index("example.hello"), plan.index("example.left"))
        self.cli("install", "--repo", "example.both")
        self.cli("check")
        self.cli("rollback", "example.hello", error="dependency")

    def test_ranges_conflict_before_activation(self):
        self.trust()
        self.cli("install", self.first)
        repo.publish(self.base, [self.fixture("left", [("hello", 1, 2)]),
                                 self.fixture("right", [("hello", 2, 4)]),
                                 self.fixture("both", [("left", 1), ("right", 1)]), repo.hello(self.base, 2)])
        self.cli("update", self.origin, self.root)
        self.cli("install", "--repo", "example.both", error="Conflicting")
        self.assertNotIn("example.left", self.cli("list"))
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_ranges_automatic_missing_dependency_and_update(self):
        self.allow_missing()
        repo.publish(self.base, [self.fixture("hello", [("lib", 1, 4)], revision=2),
                                 self.fixture("lib", [], revision=2)], strict=True)
        self.cli("auto-update", "check")
        self.assertIn("example.lib\t1.0.0-2", self.cli("list"))
        self.cli("auto-update", "enable", "example.lib")
        repo.publish(self.base, [self.fixture("lib", [], revision=3)], strict=True)
        self.cli("auto-update", "check")
        self.assertIn("example.lib\t1.0.0-3", self.cli("list"))
        self.cli("check")
        repo.publish(self.base, [self.fixture("lib", [], revision=4)])
        self.cli("auto-update", "check", error="dependency")
        self.assertIn("example.lib\t1.0.0-3", self.cli("list"))
        self.cli("check")

    def install_chain(self):
        repo.publish(self.base, [self.fixture("left", [("hello", 1)]),
                                 self.fixture("right", [("hello", 1)]),
                                 self.fixture("both", [("left", 1), ("right", 1)])])
        self.cli("update", self.origin, self.root)
        self.trust()
        self.cli("install", "--repo", "example.both")
        return Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"

    def test_diagnostics_shared_dependency_chain(self):
        self.assertIn("Checked 0 package(s)", self.cli("check"))
        self.install_chain()
        history = self.cli("history")
        self.assertIn("Checked 4 package(s) and 4 active dependency pin(s)", self.cli("check"))
        self.assertIn("Dependency mark: automatic", self.cli("show", "example.hello"))
        self.assertIn("Dependency mark: none", self.cli("show", "example.both"))
        why = self.cli("why", "example.hello")
        for parent in ("left", "right"):
            self.assertIn(f"Active example.{parent} 1.0.0-1 requires example.hello 1.0.0-1", why)
            self.assertIn(f"Active example.both 1.0.0-1 requires example.{parent} 1.0.0-1", why)
        self.assertEqual(why.count(" requires "), 4)
        self.assertIn("No active or rollback", self.cli("why", "example.both"))
        self.cli("why", "example.absent", error="not active")
        self.cli("show", "../other", error="Invalid package ID")
        self.cli("check", "example.hello", error="Usage")
        self.assertEqual(history, self.cli("history"))

    def test_diagnostics_active_and_rollback_pins(self):
        self.enroll_pair()
        self.publish_pair(2)
        self.cli("auto-update", "check")
        self.assertIn("Checked 2 package(s) and 1 active dependency pin(s)", self.cli("check"))
        shown = self.cli("show", "example.postcard")
        self.assertIn("Requires: example.hello 1.0.0-2", shown)
        self.assertIn("Rollback: 1.0.0-1", shown)
        self.assertIn("Rollback requires: example.hello 1.0.0-1", shown)
        why = self.cli("why", "example.hello")
        self.assertIn("Active example.postcard 1.0.0-2 requires example.hello 1.0.0-2", why)
        self.assertIn("Rollback example.postcard 1.0.0-1 requires example.hello 1.0.0-1", why)
        hello = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        marker = hello / "active"
        original = marker.read_bytes()
        current, previous = original.decode().splitlines()
        marker.write_text(f"{previous}\n{current}\n")
        self.cli("check", error="requires example.hello 1.0.0-2 (installed 1.0.0-1)")
        marker.unlink()
        self.cli("check", error="requires example.hello 1.0.0-2 (missing)")
        self.assertFalse(marker.exists())
        marker.write_bytes(original)
        (hello / previous / ".srvpkg-receipt").unlink()
        self.cli("check", error="Cannot read installed packages")
        self.assertEqual("", self.cli("why", "example.hello", error="Cannot read installed packages"))

    def test_cleanup_opt_in_preview_and_local_install(self):
        self.trust()
        self.assertIn("disabled", self.cli("auto-clean", "status"))
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        for release in (self.first, repo.hello(self.base, 2), repo.hello(self.base, 3)):
            self.cli("install", release)
        self.assertEqual(len(list(app.glob("p-*.app"))), 3)
        self.assertIn("Would remove 1 generation(s)", self.cli("auto-clean", "plan"))
        self.cli("auto-clean", "check", error="disabled")
        self.cli("auto-clean", "enable")
        self.assertIn("enabled", self.cli("auto-clean", "status"))
        self.assertIn("disabled", self.cli("auto-remove", "status"))
        self.assertEqual(len(list(app.glob("p-*.app"))), 3)
        policy = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/auto-clean"
        policy.write_bytes(b"enabled")
        self.cli("auto-clean", "check", error="disabled")
        self.cli("auto-clean", "enable")
        self.assertIn("Removed 2 generation(s)", self.cli("install", repo.hello(self.base, 4)))
        self.assertEqual({p.name for p in app.glob("p-*.app")}, set((app / "active").read_text().splitlines()))
        self.assertIn("1.0.0-3", self.cli("rollback", "example.hello"))
        self.cli("auto-clean", "disable")
        self.cli("remove", "example.hello")
        self.assertTrue(app.exists())
        self.assertIn("Removed 2 generation(s)", self.cli("clean"))
        self.assertFalse(app.exists())

    def test_cleanup_after_repository_install_and_separate_removal(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        store = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps"
        stage = store / "example.hello/p-1-1.app"
        stage.mkdir(parents=True)
        self.cli("auto-clean", "enable")
        self.cli("plan", "example.postcard")
        self.assertTrue(stage.exists())
        self.cli("install", "--repo", "example.postcard")
        self.assertFalse(stage.exists())
        self.cli("remove", "example.postcard")
        self.assertFalse((store / "example.postcard").exists())
        self.assertIn("example.hello", self.cli("list"))
        self.cli("auto-remove", "enable")
        self.cli("auto-remove", "plan")
        self.assertTrue((store / "example.hello/active").exists())
        self.assertIn("Removed 1 generation(s)", self.cli("auto-remove", "check"))
        self.assertFalse((store / "example.hello").exists())

    def test_cleanup_on_desktop_update_keeps_rollback_and_running_generation(self):
        self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        self.cli("auto-clean", "enable")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        first = app / (app / "active").read_text().splitlines()[0]
        executable = first / "sleep"
        shutil.copy2("/bin/sleep", executable)
        stage = app / "p-1-1.app"
        stage.mkdir()
        with subprocess.Popen([executable, "90"]) as process:
            try:
                self.cli("auto-refresh", "check")
                self.assertTrue(stage.exists())
                for revision in (2, 3):
                    repo.publish(self.base, [repo.hello(self.base, revision)])
                    result = self.cli("auto-update", "check")
                self.assertIsNone(process.poll())
                self.assertIn("Kept 1 in use", result)
                self.assertFalse(stage.exists())
                self.assertTrue(first.exists())
                self.assertIn("Kept 1 in use", self.cli("auto-clean", "plan"))
            finally:
                process.terminate()
        self.assertIn("Removed 1 generation(s)", self.cli("auto-clean", "check"))
        self.assertFalse(first.exists())
        self.assertIn("1.0.0-2", self.cli("rollback", "example.hello"))
        self.assertIn("1.0.0-3", self.cli("rollback", "example.hello"))
        self.assertIn("Removed 0 generation(s)", self.cli("auto-clean", "check"))

    def test_cleanup_defers_on_lock_and_bad_activation(self):
        self.trust()
        self.cli("install", self.first)
        self.cli("auto-clean", "enable")
        app = Path(self.env["XDG_DATA_HOME"]) / "srvros/apps/example.hello"
        lock = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/lock"
        with lock.open("r+b") as handle:
            fcntl.lockf(handle, fcntl.LOCK_EX)
            self.cli("remove", "example.hello")
        self.assertFalse((app / "active").exists())
        generation, = app.glob("p-*.app")
        (app / "active").write_bytes(b"truncated")
        for action in ("plan", "check"):
            self.cli("auto-clean", action, error="storage")
            self.assertTrue(generation.exists())
        (app / "active").unlink()
        self.assertIn("Removed 1 generation(s)", self.cli("auto-clean", "check"))
        self.assertFalse(app.exists())

    def test_removal_consent_preview_and_order(self):
        self.assertIn("disabled", self.cli("auto-remove", "status"))
        store = self.install_chain()
        self.cli("remove", "example.both")
        expected = ["example.left", "example.right", "example.hello"]
        self.assertEqual(self.cli("auto-remove", "plan").splitlines(),
                         [f"Would remove unused dependency {name}." for name in expected])
        self.cli("auto-remove", "check", error="disabled")
        self.cli("auto-remove", "enable")
        self.assertIn("enabled", self.cli("auto-remove", "status"))
        policy = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/auto-remove"
        policy.write_bytes(b"enabled")
        self.cli("auto-remove", "check", error="disabled")
        self.cli("auto-remove", "enable")
        self.cli("auto-remove", "disable")
        self.cli("auto-remove", "check", error="disabled")
        for name in expected:
            self.assertIn(name, self.cli("list"))
        self.cli("auto-remove", "enable")
        self.assertEqual(self.cli("auto-remove", "check").splitlines(),
                         [f"Removed unused dependency {name}." for name in expected])
        self.assertIn("No installed", self.cli("list"))
        self.assertIn("No unused", self.cli("auto-remove", "check"))
        self.assertTrue((store / "example.left").exists())
        self.cli("clean")
        self.assertFalse((store / "example.left").exists())

    def test_removal_keeps_explicit_installs_and_shared_pins(self):
        self.install_chain()
        self.cli("install", "--repo", "example.left")
        self.cli("auto-remove", "enable")
        result = self.cli("remove", "example.both")
        self.assertIn("Removed unused dependency example.right.", result)
        self.assertIn("example.left", self.cli("list"))
        self.assertIn("example.hello", self.cli("list"))
        self.assertIn("Removed unused dependency example.hello.", self.cli("remove", "example.left"))
        self.cli("install", "--repo", "example.hello")
        self.cli("install", "--repo", "example.right")
        self.cli("remove", "example.right")
        self.assertIn("example.hello", self.cli("list"))

    def test_removal_requires_current_marks(self):
        store = self.install_chain()
        left = store / "example.left"
        right = store / "example.right"
        (left / ".dependency").unlink()
        (right / ".dependency").write_bytes((store / "example.hello/.dependency").read_bytes())
        self.cli("remove", "example.both")
        self.cli("auto-remove", "enable")
        self.assertIn("No unused", self.cli("auto-remove", "check"))

    def test_removal_checks_whole_inventory_before_deactivating(self):
        store = self.install_chain()
        left = store / "example.left"
        right = store / "example.right"
        self.cli("remove", "example.both")
        receipt = right / (right / "active").read_text().splitlines()[0] / ".srvpkg-receipt"
        receipt.unlink()
        self.cli("auto-remove", "enable")
        self.cli("auto-remove", "check", error="storage")
        self.assertTrue((left / "active").exists())

    def test_removal_defers_to_repository_writer(self):
        self.install_chain()
        self.cli("auto-remove", "enable")
        lock = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/lock"
        with lock.open("r+b") as handle:
            fcntl.lockf(handle, fcntl.LOCK_EX)
            self.cli("remove", "example.both")
            self.assertIn("example.left", self.cli("list"))
        self.cli("auto-remove", "check")
        self.assertIn("No installed", self.cli("list"))

    def test_removal_defers_running_dependency_and_its_pins(self):
        store = self.install_chain()
        left = store / "example.left"
        executable = left / (left / "active").read_text().splitlines()[0] / "sleep"
        shutil.copy2("/bin/sleep", executable)
        self.cli("auto-remove", "enable")
        with subprocess.Popen([executable, "60"]) as process:
            try:
                self.cli("remove", "example.both")
                self.assertIsNone(process.poll())
                installed = self.cli("list")
                self.assertIn("example.left", installed)
                self.assertIn("example.hello", installed)
                self.assertNotIn("example.right", installed)
            finally:
                process.terminate()
        self.cli("auto-remove", "check")
        self.assertIn("No installed", self.cli("list"))

    def test_removal_after_automatic_update_waits_for_rollback_pin(self):
        self.allow_missing()
        self.cli("auto-remove", "enable")
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [])])
        self.cli("auto-update", "check")
        self.assertIn("example.reader", self.cli("list"))
        repo.publish(self.base, [repo.hello(self.base, 3)])
        self.cli("auto-update", "check")
        self.assertIn("example.reader", self.cli("list"))
        self.assertIn("No unused", self.cli("auto-remove", "plan"))
        repo.publish(self.base, [repo.hello(self.base, 4)])
        self.assertIn("Removed unused dependency example.reader.", self.cli("auto-update", "check"))
        self.assertNotIn("example.reader", self.cli("list"))
        self.assertIn("example.hello\t1.0.0-4", self.cli("list"))

    def test_removal_protects_enrolled_dependency(self):
        self.allow_missing()
        repo.publish(self.base, [self.fixture("hello", [("reader", 1)], revision=2),
                                 self.fixture("reader", [])])
        self.cli("auto-update", "check")
        self.cli("auto-update", "enable", "example.reader")
        self.cli("auto-remove", "enable")
        self.cli("remove", "example.hello")
        self.assertIn("example.reader", self.cli("list"))
        self.cli("auto-update", "disable", "example.reader")
        self.cli("auto-remove", "check")
        self.assertIn("No installed", self.cli("list"))

    def test_postcard_plan_and_active_dependency(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        source = self.cli("source")
        self.assertIn(self.origin, source)
        self.assertIn(hashlib.sha256(self.root.read_bytes()).hexdigest(), source)
        self.assertIn("Packages: 2", source)
        self.assertEqual(self.cli("plan", "example.postcard").splitlines(),
                         ["Install example.hello 1.0.0-1", "Install example.postcard 1.0.0-1"])
        self.assertIn("No installed", self.cli("list"))
        self.cli("install", "--repo", "example.postcard")
        self.cli("remove", "example.hello", error="dependency")
        self.cli("remove", "example.postcard")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("update")
        self.assertIn("Keep example.hello 1.0.0-1", self.cli("install", "--repo", "example.postcard"))
        self.cli("install", "--repo", "example.hello", error="dependency")
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_shared_transitive_dependency(self):
        repo.publish(self.base, [self.fixture("left", [("hello", 1)]),
                                 self.fixture("right", [("hello", 1)]),
                                 self.fixture("both", [("left", 1), ("right", 1)])])
        self.cli("update", self.origin, self.root)
        self.trust()
        result = self.cli("install", "--repo", "example.both")
        self.assertEqual([line.split()[1] for line in result.splitlines()],
                         ["example.hello", "example.left", "example.right", "example.both"])

    def test_failed_plans_activate_nothing(self):
        repo.publish(self.base, [self.fixture("one", [("two", 1)]), self.fixture("two", [("one", 1)]),
                                 self.fixture("absent", [("hello", 1), ("missing", 1)]),
                                 self.fixture("wrong", [("hello", 2)]),
                                 self.fixture("conflict", [("hello", 1), ("wrong", 1)])])
        self.cli("update", self.origin, self.root)
        self.trust()
        for name, reason in [("one", "cycle"), ("absent", "unavailable"), ("wrong", "unavailable"),
                             ("conflict", "Conflicting")]:
            with self.subTest(name=name):
                self.cli("install", "--repo", "example." + name, error=reason)
                self.assertIn("No installed", self.cli("list"))

    def test_damaged_dependency_activates_nothing(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        digest = hashlib.sha256(self.first.read_bytes()).hexdigest()
        archive = self.public / "pool" / (digest + ".srvpkg")
        archive.write_bytes(archive.read_bytes()[:-1] + b"x")
        self.cli("install", "--repo", "example.postcard", error="hash mismatch")
        self.assertIn("No installed", self.cli("list"))

    def test_mirror_export_native_install_and_withdrawal(self):
        requests = self.enroll_pair()
        repo.publish(self.base, [], withdraw=["example.postcard"])
        self.cli("auto-refresh", "check")
        self.assertIn("absent from catalog", self.cli("auto-update", "plan", "example.postcard"))
        self.assertIn("example.postcard", self.cli("list"))
        self.cli("install", "--repo", "example.postcard", error="not in repository")
        self.publish_pair(2)
        snapshot = self.base / "snapshot"
        repo.export(self.base, snapshot)
        self.public.rename(self.base / "original")
        snapshot.rename(self.public)
        requests.clear()
        self.cli("auto-update", "check")
        self.assertEqual(self.cli("list").count("1.0.0-2"), 2)
        self.assertEqual(sum(path.startswith("/pool/") for path in requests), 2)
        self.cli("remove", "example.postcard")
        self.cli("remove", "example.hello")
        self.cli("install", "--repo", "example.postcard")
        self.assertIn("Checked 2 package(s)", self.cli("check"))

    def test_root_rotation_chains_and_reenrollment(self):
        url, requests = self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        opt = ("--source", "extras")
        self.cli(*opt, "update", url, self.root, self.base / "private/tls/ca.pem")
        for _ in range(2):
            repo.publish(self.base, [], rotate=True)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        repo.check(self.base)
        self.cli("update", error="timestamp")
        requests.clear()
        self.cli("rotate-root", "3")
        self.assertEqual(requests[:2], ["/metadata/2.root.json", "/metadata/3.root.json"])
        self.assertIn("Root version: 3", self.cli("source"))
        self.assertIn("Root version: 1", self.cli(*opt, "source"))
        self.cli("rotate-root", "2", error="newer root")
        self.cli("update", url, self.root, self.base / "private/tls/ca.pem", error="pinned root")
        self.assertIn("disabled", self.cli("auto-refresh", "status"))
        self.cli("auto-refresh", "enable")
        self.assertIn("disabled", self.cli("auto-update", "status", "example.hello"))
        self.cli("auto-update", "enable", "example.hello")
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        cache = self.base / "tuf"
        cache.mkdir()
        client = Updater(str(cache), self.origin + "/metadata/", target_base_url=self.origin + "/",
                         bootstrap=self.root.read_bytes())
        client.refresh()
        self.switch_profile()
        self.cli("update", self.origin, self.base / "private/roles-3/root.json")
        self.assertIn("Root version: 3", self.cli("source"))

    def test_root_rotation_preserves_generation_floor(self):
        self.cli("update", self.origin, self.root)
        repo.publish(self.base, [], rotate=True)
        roles = self.base / "private/roles-2"
        targets = repo.Metadata.from_bytes((self.metadata / "targets.json").read_bytes()).signed.targets
        for name, data in repo.sign_metadata(roles, 1, targets, None):
            (self.metadata / (name + ".json")).write_bytes(data)
        self.cli("rotate-root", "2", error="rollback")
        self.cli("update", error="Retry rotate-root")
        repo.publish(self.base, [])
        self.cli("rotate-root", "2")
        self.assertIn("Generation: 3", self.cli("source"))

    def test_root_rotation_rejects_bad_signatures_and_gaps(self):
        self.cli("update", self.origin, self.root)
        repo.publish(self.base, [], rotate=True)
        path = self.metadata / "2.root.json"
        original = path.read_bytes()
        for index in (0, 1):
            damaged = json.loads(original)
            damaged["signatures"][index]["sig"] = "00" * 64
            path.write_text(json.dumps(damaged, separators=(",", ":")))
            self.cli("rotate-root", "2", error="Invalid repository root transition")
            self.assertIn("Root version: 1", self.cli("source"))
        for version in ("0", "-1", "02", "2x", "66"):
            self.cli("rotate-root", version, error="newer root")
        repo.publish(self.base, [], rotate=True)
        path.write_bytes((self.metadata / "3.root.json").read_bytes())
        self.cli("rotate-root", "3", error="Invalid repository root transition")
        path.write_bytes(original)
        third = self.metadata / "3.root.json"
        contents = third.read_bytes()
        third.unlink()
        self.cli("rotate-root", "3", error="Root download failed")
        self.assertIn("Pending root version 2", self.cli("source", error="Retry rotate-root"))
        self.cli("search", "hello", error="Retry rotate-root")
        self.cli("update", self.origin, self.root, error="Retry rotate-root")
        third.write_bytes(contents)
        timestamp = self.metadata / "timestamp.json"
        valid = timestamp.read_bytes()
        timestamp.write_bytes(b"{}")
        self.cli("rotate-root", "3", error="timestamp")
        self.assertIn("Pending root version 3", self.cli("source", error="Retry rotate-root"))
        timestamp.write_bytes(valid)
        self.cli("rotate-root", "3")
        self.assertIn("Root version: 3", self.cli("source"))

    def test_delegation_reference_client_and_install(self):
        self.cli("update", self.origin, self.root)
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)], delegate=["example.hello"])
        repo.check(self.base)
        repo.export(self.base, self.base / "static")
        child = self.metadata / "extras.json"
        self.assertEqual(child.read_bytes(), (self.base / "static/metadata/extras.json").read_bytes())
        cache = self.base / "tuf"
        cache.mkdir()
        client = Updater(str(cache), self.origin + "/metadata/", target_base_url=self.origin + "/",
                         bootstrap=self.root.read_bytes())
        client.refresh()
        path = repo.read_catalog(self.base / "private")["packages"]["example.hello"]["path"]
        info = client.get_targetinfo(path)
        self.assertEqual(info.custom["id"], "example.hello")
        client.download_target(info, str(self.base / "downloaded"))
        self.assertEqual(self.first.read_bytes(), (self.base / "downloaded").read_bytes())
        self.cli("update")
        self.assertIn("Delegated role: extras", self.cli("source"))
        self.cli("install", "--repo", "example.postcard", error="trusted publisher")
        self.trust()
        self.assertEqual(self.cli("plan", "example.postcard").splitlines(),
                         ["Install example.hello 1.0.0-1", "Install example.postcard 1.0.0-1"])
        self.cli("cache", "example.postcard")
        child.unlink()
        self.cli("update", error="Delegated metadata")
        self.cli("install", "--offline", "example.postcard")
        self.assertIn("example.hello", self.cli("list"))

    def test_delegation_offline_signer_cli(self):
        def command(directory, *args):
            return subprocess.check_output([sys.executable, repo.HERE / "repo.py", "--base", directory, *args],
                                           text=True, timeout=45)

        command(self.base, "publish", repo.build_app(self.base, "postcard", 1))
        preview = command(self.base, "publish", "--dry-run", "--delegate", "example.hello")
        self.assertIn("Would publish generation 3", preview)
        self.assertIn("example.hello 1.0.0-1 (extras)", preview)
        signer = self.base / "signer"
        command(signer, "extras-init", self.base / "private/publisher.pub")
        command(signer, "sign-extras", "3", self.first)
        command(self.base, "publish", "--delegate", "example.hello", "--extras-key", signer / "extras.pub",
                "--extras-metadata", signer / "extras-3.json")
        command(self.base, "check")
        export = self.base / "exported"
        command(self.base, "export", export)
        self.assertEqual({p.name for p in export.iterdir()}, {"pool", "metadata"})
        self.assertFalse(list(export.rglob("*.pem")))
        self.public.rename(self.base / "original")
        export.rename(self.public)
        self.cli("update", self.origin, self.root)
        self.assertIn("Delegated role: extras", self.cli("source"))
        self.trust()
        self.cli("install", "--repo", "example.postcard")
        self.assertIn("example.hello", self.cli("list"))

    def test_delegation_replaces_lost_signer(self):
        signer = self.base / "signer"
        replacement = self.base / "replacement"
        for directory in (signer, replacement):
            repo.extras_init(directory, self.base / "private/publisher.pub")
        repo.publish(self.base, [], delegate=["example.hello"], extras_key=signer / "extras.pub",
                     extras_metadata=repo.sign_extras(signer, 2, [self.first]))
        self.cli("update", self.origin, self.root)
        # The old signer is unavailable during the transition.
        signer.rename(self.base / "retired")
        approval = repo.sign_extras(replacement, 3, [self.first])
        with self.assertRaises(ValueError):
            repo.publish(self.base, [], rotate=True, extras_metadata=approval)
        self.assertEqual(repo.read_catalog(self.base / "private")["version"], 2)
        repo.publish(self.base, [], rotate=True, extras_key=replacement / "extras.pub", extras_metadata=approval)
        self.cli("rotate-root", "2")
        self.assertIn("Delegated role: extras", self.cli("source"))
        newer = repo.hello(self.base, 2)
        with self.assertRaises(ValueError):
            repo.publish(self.base, [newer], extras_metadata=repo.sign_extras(self.base / "retired", 4, [newer]))
        repo.check(self.base)
        repo.publish(self.base, [newer], extras_metadata=repo.sign_extras(replacement, 4, [newer]))
        self.cli("update")
        self.assertIn("1.0.0-2", self.cli("search", "Hello"))

    def test_delegation_rotation_and_refresh(self):
        repo.publish(self.base, [], delegate=["example.hello"])
        url, requests = self.installed_mirror()
        self.assertIn("/metadata/extras.json", requests)
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        repo.publish(self.base, [], rotate=True)
        repo.check(self.base)
        child = self.metadata / "extras.json"
        valid = child.read_bytes()
        child.write_bytes(b"{}")
        self.cli("rotate-root", "2", error="snapshot")
        self.cli("source", error="Retry rotate-root")
        child.write_bytes(valid)
        self.cli("rotate-root", "2")
        self.assertIn("Root version: 2", self.cli("source"))
        repo.publish(self.base, [], reclaim=["example.hello"])
        self.cli("update")
        self.assertIn("example.hello", self.cli("search", "Hello"))
        self.assertFalse(repo.Metadata.from_bytes(child.read_bytes()).signed.targets)
        self.assertIn(url, self.cli("source"))

    def test_delegation_signed_scope_and_expiry(self):
        self.cli("update", self.origin, self.root)
        state = self.base / "private"
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)], delegate=["example.hello"])
        top = repo.Metadata.from_bytes((self.metadata / "targets.json").read_bytes()).signed
        child = repo.Metadata.from_bytes((self.metadata / "extras.json").read_bytes()).signed
        paths = top.delegations.roles["extras"].paths

        def refresh_invalid(signer="extras", message="delegated targets"):
            # Re-sign all parent links so the delegated role is actually checked.
            data = {"targets": repo.signed(top, state), "extras": repo.signed(child, state, signer)}
            links = {k + ".json": repo.MetaFile.from_data(2, v, ["sha256"]) for k, v in data.items()}
            data["snapshot"] = repo.signed(repo.Snapshot(2, expires=top.expires, meta=links), state)
            link = repo.MetaFile.from_data(2, data["snapshot"], ["sha256"])
            data["timestamp"] = repo.signed(repo.Timestamp(2, expires=top.expires, snapshot_meta=link), state)
            for role, raw in data.items():
                (self.metadata / f"{role}.json").write_bytes(raw)
            self.cli("update", error=message)
            self.assertIn("Packages: 1", self.cli("source"))
            with self.assertRaises(ValueError):
                repo.check(self.base)

        refresh_invalid("targets")
        original = paths[0]
        paths[0] = "pool/*"
        refresh_invalid()
        paths[0] = original
        item = next(iter(child.targets.values()))
        item.custom["id"] = "example.postcard"
        refresh_invalid()
        item.custom["id"] = "example.hello"
        child.expires = datetime.now(timezone.utc) - timedelta(days=1)
        refresh_invalid()

    def test_delegation_requires_snapshot_continuity(self):
        repo.publish(self.base, [], delegate=["example.hello"])
        self.cli("update", self.origin, self.root)
        state = self.base / "private"
        targets = repo.Metadata.from_bytes((self.metadata / "extras.json").read_bytes()).signed.targets
        for role, data in repo.sign_metadata(state, 3, targets, None):
            (self.metadata / (role + ".json")).write_bytes(data)
        self.cli("update", error="removal of delegated")
        self.assertIn("example.hello", self.cli("search", "Hello"))

    def test_reference_client(self):
        cache = self.base / "tuf"
        cache.mkdir()
        client = Updater(str(cache), self.origin + "/metadata/", target_base_url=self.origin + "/",
                         bootstrap=self.root.read_bytes())
        client.refresh()
        path = next((self.public / "pool").glob("*.srvpkg")).relative_to(self.public).as_posix()
        target = client.get_targetinfo(path)
        self.assertEqual(target.custom["id"], "example.hello")
        out = self.base / "download"
        client.download_target(target, str(out))
        self.assertEqual(out.read_bytes(), self.first.read_bytes())

    def test_install_upgrade_rollback(self):
        self.cli("update", self.origin, self.root)
        self.assertIn("example.hello", self.cli("search", "HELLO"))
        self.cli("install", "--repo", "example.hello", error="trusted publisher")
        self.trust()
        file = self.base / "hello.srvpkg"
        self.cli("download", "example.hello", file)
        self.assertEqual(file.read_bytes(), self.first.read_bytes())
        self.cli("download", "example.hello", file, error="new output")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("1.0.0-1", self.cli("list"))
        second = repo.hello(self.base, 2)
        repo.publish(self.base, [second])
        self.cli("update")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.cli("rollback", "example.hello")
        self.assertIn("1.0.0-1", self.cli("list"))
        with self.assertRaisesRegex(ValueError, "downgrade"):
            repo.publish(self.base, [self.first])
        self.assertEqual(len(list((self.public / "pool").iterdir())), 2)

    def test_bad_refresh_preserves_catalog(self):
        self.cli("update", self.origin, self.root)
        saved = self.base / "original"
        shutil.copytree(self.metadata, saved)
        repo.publish(self.base, [])
        self.cli("update")
        for name in ("timestamp", "snapshot", "targets"):
            path = self.metadata / (name + ".json")
            original = path.read_bytes()
            offset = original.index(b'"sig":"') + len(b'"sig":"')
            changed = b"1" if original[offset:offset + 1] == b"0" else b"0"
            path.write_bytes(original[:offset] + changed + original[offset + 1:])
            self.cli("update", error="Invalid")
            path.write_bytes(original)
        shutil.copytree(saved, self.metadata, dirs_exist_ok=True)
        self.cli("update", error="rollback")
        repo.publish(self.base, [], datetime.now(timezone.utc) - timedelta(days=2))
        self.cli("update", error="expired")
        self.assertIn("example.hello", self.cli("search", "ello"))
        self.cli("update", "http://127.0.0.1:0", self.root, error="IPv4")
        self.cli("install", "--repo", "example.missing", error="not in repository")

    def test_publisher_verifies_before_indexing(self):
        other = self.base / "other"
        repo.initialize(other)
        wrong_signer = repo.hello(other, 2)
        timestamp = self.metadata / "timestamp.json"
        original = timestamp.read_bytes()
        with self.assertRaises(subprocess.CalledProcessError):
            repo.publish(self.base, [wrong_signer])
        self.assertEqual(timestamp.read_bytes(), original)
        self.assertEqual(len(list((self.public / "pool").iterdir())), 1)
        with self.assertRaises(FileExistsError):
            repo.initialize(self.base)

    def test_tampered_package_and_wrong_root(self):
        other = self.base / "other"
        repo.initialize(other)
        self.cli("update", self.origin, other / "private/root.json", error="timestamp")
        self.cli("update", self.origin, self.root)
        self.cli("update", self.origin, other / "private/root.json", error="pinned root")
        self.trust()
        path = next((self.public / "pool").glob("*.srvpkg"))
        data = path.read_bytes()
        path.write_bytes(data[:-1] + b"x")
        self.cli("install", "--repo", "example.hello", error="hash mismatch")
        path.write_bytes(data[:-100])
        self.cli("install", "--repo", "example.hello", error="Incomplete")
        self.assertIn("No installed", self.cli("list"))
        self.assertFalse(any(self.public.rglob("*.pem")))


if __name__ == "__main__":
    unittest.main()
