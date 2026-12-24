"""Native profile clock rollback tests. Never adjust the host clock."""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import unittest

import repo
import test_repo


class ProfileClockTest(unittest.TestCase):
    # Exercise the same disposable mirrors and real client as the repository suite.
    cli = test_repo.RepositoryTest.cli
    trust = test_repo.RepositoryTest.trust
    tls_mirror = test_repo.RepositoryTest.tls_mirror
    installed_mirror = test_repo.RepositoryTest.installed_mirror
    review_while = test_repo.RepositoryTest.review_while

    def setUp(self):
        test_repo.RepositoryTest.setUp(self)
        self.directory = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository"
        self.active = self.directory / "active"
        self.clock = self.directory / "clock"

    def checkpoint(self, stamp=b"2099-01-01T00:00:00Z"):
        record = stamp + b"\n" + hashlib.sha256(stamp).hexdigest().encode() + b"\n"
        self.clock.write_bytes(record)
        return record

    def test_regression_blocks_all_catalog_paths_without_network(self):
        url, requests = self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        self.cli("cache", "example.hello")
        requests.clear()
        active = self.active.read_bytes()
        future = self.checkpoint()
        for command in (("source",), ("search", "hello"), ("list", "--upgradable"),
                        ("candidates", "example.hello"), ("--preferred", "plan", "example.hello"),
                        ("download", "example.hello", self.base / "hello.srvpkg"),
                        ("plan", "--offline", "example.hello"), ("install", "--offline", "example.hello"),
                        ("install", "--repo", "example.hello"), ("cache", "example.hello"),
                        ("update",), ("update", url, self.root, self.base / "private/tls/ca.pem"),
                        ("rotate-root", "2"), ("auto-update", "plan"),
                        ("auto-refresh", "check"), ("auto-update", "check")):
            with self.subTest(command=command):
                self.cli(*command, error="clock moved backwards")
        self.assertIn("enabled", self.cli("auto-refresh", "status"))
        self.cli("auto-update", "disable", "example.hello")
        self.cli("auto-refresh", "disable")
        self.assertEqual(requests, [])
        self.assertEqual(self.active.read_bytes(), active)
        self.assertEqual(self.clock.read_bytes(), future)

    def test_corrected_clock_needs_fresh_newer_pinned_metadata(self):
        self.cli("update", self.origin, self.root)
        previous = self.active.read_bytes()
        future = self.checkpoint()
        self.cli("update", "--recover-clock", error="newer repository generation")
        repo.publish(self.base, [], datetime.now(timezone.utc) - timedelta(days=2))
        self.cli("update", "--recover-clock", error="expired")
        self.assertEqual(self.active.read_bytes(), previous)
        self.assertEqual(self.clock.read_bytes(), future)
        repo.publish(self.base, [])
        self.cli("update", error="clock moved backwards")
        self.cli("update", "--recover-clock")
        self.assertLess(self.clock.read_bytes(), future)
        self.assertIn("Generation: 3", self.cli("source"))
        self.assertEqual(self.active.read_bytes().splitlines()[:2], previous.splitlines()[:2])

    def test_checkpoint_damage_and_legacy_migration(self):
        self.cli("update", self.origin, self.root)
        record = self.clock.read_bytes()
        self.clock.write_bytes(b"1" + record[1:])
        self.cli("search", "hello", error="Invalid repository clock")
        self.clock.unlink()
        self.cli("update", error="Missing or inaccessible repository clock")
        self.active.write_bytes(self.active.read_bytes().replace(b"clock-v1\n", b""))
        self.assertIn("example.hello", self.cli("search", "hello"))
        self.cli("update")
        self.assertIn(b"clock-v1\n", self.active.read_bytes())
        self.assertGreaterEqual(self.clock.read_bytes(), record)

    def test_named_source_and_unchanged_background_refresh(self):
        url, _ = self.installed_mirror()
        opt = ("--source", "extras")
        self.cli(*opt, "update", url, self.root, self.base / "private/tls/ca.pem")
        self.cli("auto-refresh", "enable")
        future = self.checkpoint()
        self.assertIn("example.hello", self.cli(*opt, "search", "hello"))
        self.cli(*opt, "update")
        self.assertEqual(self.clock.read_bytes(), future)
        old = self.checkpoint(b"2020-01-01T00:00:00Z")
        inode = self.active.stat().st_ino
        self.cli("auto-refresh", "check")
        self.assertEqual(self.active.stat().st_ino, inode)
        self.assertGreater(self.clock.read_bytes(), old)

    def test_expiry_observation_and_successful_previews(self):
        self.cli("update", self.origin, self.root)
        old = self.checkpoint(b"2020-01-01T00:00:00Z")
        self.cli("search", "hello")
        self.cli("auto-update", "plan")
        self.assertEqual(self.clock.read_bytes(), old)
        lines = self.active.read_bytes().split(b"\n")
        repo.publish(self.base, [], datetime.now(timezone.utc) - timedelta(days=2))
        lines[2:5] = [(self.metadata / f"{role}.json").read_bytes() for role in ("timestamp", "snapshot", "targets")]
        self.active.write_bytes(b"\n".join(lines))
        self.cli("search", "hello", error="expired")
        self.assertGreater(self.clock.read_bytes(), old)

    def test_recovery_with_interrupted_root_rotation(self):
        self.cli("update", self.origin, self.root)
        future = self.checkpoint()
        repo.publish(self.base, [], rotate=True)
        timestamp = self.metadata / "timestamp.json"
        valid = timestamp.read_bytes()
        timestamp.write_bytes(b"{}")
        self.cli("rotate-root", "2", "--recover-clock", error="timestamp")
        self.assertEqual(self.clock.read_bytes(), future)
        self.assertIn(b"\nrotation\n", self.active.read_bytes())
        timestamp.write_bytes(valid)
        self.cli("rotate-root", "2", error="clock moved backwards")
        self.cli("rotate-root", "2", "--recover-clock")
        self.assertIn("Root version: 2", self.cli("source"))
        self.assertLess(self.clock.read_bytes(), future)

    def test_browser_confirmation_rechecks_clock(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        self.review_while("example.hello", 1, self.checkpoint, "clock moved backwards")
        self.assertNotIn("example.hello", self.cli("list"))

    def test_time_regression_while_unlocked(self):
        trigger = None

        def before_get(path):
            if trigger and path.startswith(trigger):
                self.checkpoint()

        self.installed_mirror(before_get)
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        active, clock = self.active.read_bytes(), self.clock.read_bytes()
        repo.publish(self.base, [repo.hello(self.base, 2)])
        trigger = "/metadata/"
        self.cli("auto-refresh", "check", error="clock moved backwards")
        self.assertEqual(self.active.read_bytes(), active)
        self.clock.write_bytes(clock)
        trigger = "/pool/"
        self.cli("auto-update", "check", error="clock moved backwards")
        self.assertIn("1.0.0-1", self.cli("list"))
        self.clock.write_bytes(clock)
        self.cli("upgrade", "example.hello", error="clock moved backwards")
        self.assertIn("1.0.0-1", self.cli("list"))
