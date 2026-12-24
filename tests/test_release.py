"""Verify immutable local promotion using real signed archives and isolated stores."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
import tempfile
import unittest

import release
import repo


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.store = self.base / "releases"
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)], delegate=["example.hello"])

    def run_release(self, *args, **kwargs):
        return release.release(self.base, self.store, *args, **kwargs)

    def test_release_channels(self):
        report = self.run_release("stage", minimum_hours=1)
        self.assertEqual(report["generation"], 1)
        self.assertEqual(report, self.run_release("stage"))
        self.assertEqual(report, self.run_release("check", 1))
        for channel in release.CHANNELS:
            self.run_release("promote", 1, channel)
            tree = self.store / channel
            self.assertEqual({p.name for p in tree.iterdir()}, {"metadata", "pool"})
            self.assertTrue((tree / "metadata/extras.json").exists())
        repo.publish(self.base, [], rotate=True)
        self.run_release("stage")
        self.run_release("promote", 2, "testing")
        self.assertEqual(os.readlink(self.store / "testing"), "generation-2/public")
        self.assertEqual(os.readlink(self.store / "stable"), "generation-1/public")
        self.assertEqual(report, self.run_release("check", 1))
        with self.assertRaisesRegex(ValueError, "current publisher"):
            self.run_release("promote", 1, "testing")
        self.assertEqual(os.readlink(self.store / "testing"), "generation-2/public")

    def test_tamper_keeps_previous_channel(self):
        self.run_release("stage")
        self.run_release("promote", 1, "stable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.run_release("stage")
        tree = self.store / "generation-2/public"
        archive, = (tree / "pool").iterdir()
        original = archive.read_bytes()
        archive.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.run_release("promote", 2, "stable")
        archive.write_bytes(original)
        (tree / "extra").symlink_to(self.base / "private")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.run_release("promote", 2, "stable")
        (tree / "extra").unlink()
        path = tree / "metadata/extras.json"
        path.unlink()
        path.symlink_to(self.base / "public/metadata/extras.json")
        with self.assertRaisesRegex(ValueError, "linked"):
            self.run_release("promote", 2, "stable")
        self.assertEqual(os.readlink(self.store / "stable"), "generation-1/public")

    def test_expiry_and_path_guards(self):
        with self.assertRaisesRegex(ValueError, "deployment window"):
            self.run_release("stage", minimum_hours=25)
        self.assertFalse((self.store / "generation-1").exists())
        for directory in ("private", "public"):
            with self.assertRaisesRegex(ValueError, "separate"):
                release.release(self.base, self.base / directory / "versions", "stage")
        self.run_release("stage")
        channel = self.store / "development"
        channel.write_text("local")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            self.run_release("promote", 1, "development")
        self.assertEqual(channel.read_text(), "local")
        with self.assertRaisesRegex(ValueError, "channel"):
            self.run_release("promote", 1, "../outside")

    def test_channel_cli_native_refresh(self):
        def cli(*args):
            cmd = [sys.executable, repo.HERE / "release.py", "--base", self.base, *args]
            return json.loads(subprocess.check_output(cmd, timeout=60))

        self.assertEqual(cli("stage")["packages"], 1)
        cli("promote", "1", "testing")
        home = self.base / "profile"
        home.mkdir()
        env = dict(os.environ, HOME=str(home), SRVROS_DESKTOP_HOME=str(home),
                   SRVROS_PROFILE_ID="12345678-1234-4234-8234-123456789abc",
                   XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
                   XDG_CACHE_HOME=str(home / ".cache"))
        handler = partial(SimpleHTTPRequestHandler, directory=str(self.store / "testing"))
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                tool = [repo.OS / "build/tools/srvpkg-host", "update"]
                origin = f"http://127.0.0.1:{server.server_port}"
                first = subprocess.check_output([*tool, origin, self.base / "private/root.json"],
                                                env=env, text=True, timeout=30)
                self.assertIn("generation 1", first)
                repo.publish(self.base, [repo.hello(self.base, 2)])
                cli("stage")
                cli("promote", "2", "development")
                renewed = cli("renew", "testing")
                self.assertEqual(renewed["generation"], 3)
                updated = subprocess.check_output(tool, env=env, text=True, timeout=30)
                self.assertIn("generation 3", updated)
                # The staged package selection is now older than the client's
                # metadata floor. Promotion must not lower that floor.
                self.assertEqual(cli("promote", "2", "testing")["generation"], 4)
                updated = subprocess.check_output(tool, env=env, text=True, timeout=30)
                self.assertIn("generation 4", updated)
                self.assertEqual(release.channel_generation(self.store / "development"), 2)
            finally:
                server.shutdown()

    def test_system_channel(self):
        base = self.base / "system"
        repo.initialize(base, system=True)
        repo.publish(base, [repo.hello(base, 1)])
        self.run_release("stage")
        with self.assertRaisesRegex(ValueError, "different mirror"):
            release.release(base, self.store, "stage")
        store = base / "releases"
        self.assertEqual(release.release(base, store, "stage")["scope"], "system")
        release.release(base, store, "promote", 1, "testing")
        self.assertTrue((store / "testing/metadata/targets.json").is_file())
