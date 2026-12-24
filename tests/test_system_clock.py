"""Exercise the live repository clock in a disposable administrative root."""
from datetime import datetime, timedelta, timezone
import hashlib
from unittest import mock

import repo
import test_live


class SystemClockTest(test_live.LiveFixture):
    mirror = test_live.LiveTest.mirror
    provision = test_live.LiveTest.provision

    def setUp(self):
        super().setUp()
        self.mirror()
        self.directory = self.volume / "var/srvpkg/repository"
        self.active = self.directory / "active"
        self.clock = self.directory / "clock"

    def checkpoint(self, stamp=b"2099-01-01T00:00:00Z"):
        record = stamp + b"\n" + hashlib.sha256(stamp).hexdigest().encode() + b"\n"
        self.clock.write_bytes(record)
        return record

    def expired(self, document):
        timestamp = repo.Metadata.from_bytes(document).signed
        timestamp.expires = datetime.now(timezone.utc) - timedelta(days=2)
        return repo.signed(timestamp, self.base / "private")

    def test_read_only_preview_and_authenticated_expiry(self):
        self.client("update")
        self.client("auto-update", "refresh-only")
        old = self.checkpoint(b"2020-01-01T00:00:00Z")
        self.client("search")
        self.client("plan", "--repo", "example.system-hello")
        self.assertEqual(self.clock.read_bytes(), old)
        self.client("auto-update", "check")
        self.assertGreater(self.clock.read_bytes(), old)
        self.checkpoint(b"2020-01-01T00:00:00Z")
        record = self.active.read_bytes()
        stamp = (self.base / "public/metadata/timestamp.json").read_bytes()
        self.active.write_bytes(record.replace(stamp, self.expired(stamp)))
        self.assertIn("expired", self.client("search", ok=False))
        self.assertGreater(self.clock.read_bytes(), old)

    def test_automatic_and_manual_catalog_use_blocked(self):
        self.client("update")
        self.client("install", "--repo", "example.system-hello")
        self.client("auto-update", "enable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        old = self.active.read_bytes()
        future = self.checkpoint()
        for command in (("update",), ("search",), ("plan", "--repo", "example.system-hello"),
                        ("install", "--repo", "example.system-hello"), ("upgrade", "--plan"),
                        ("upgrade",), ("auto-update", "plan"), ("auto-update", "check")):
            with self.subTest(command=command):
                self.assertIn("clock moved backwards", self.client(*command, ok=False))
        self.client("auto-update", "status")
        self.client("auto-update", "disable")
        self.assertIn("clock moved backwards", self.client("rotate-root", "2", ok=False))
        self.assertEqual(self.active.read_bytes(), old)
        self.assertEqual(self.clock.read_bytes(), future)
        self.assertIn("generation 1.", self.client("check"))
        self.assertIn("revision 1", self.version.read_text())

    def test_recovery_rejects_stale_catalog_and_records_newer_one(self):
        self.assertIn("update first", self.client("update", "--recover-clock", ok=False))
        self.client("update")
        old = self.active.read_bytes()
        future = self.checkpoint()
        self.assertIn("newer system catalog", self.client("update", "--recover-clock", ok=False))
        repo.publish(self.base, [])
        stamp = self.base / "public/metadata/timestamp.json"
        valid = stamp.read_bytes()
        stamp.write_bytes(self.expired(valid))
        self.assertIn("expired", self.client("update", "--recover-clock", ok=False))
        stamp.write_bytes(valid)
        self.assertEqual(self.clock.read_bytes(), future)
        self.assertEqual(self.active.read_bytes(), old)
        repo.publish(self.base, [])
        self.assertIn("generation 3", self.client("update", "--recover-clock"))
        self.assertLess(self.clock.read_bytes(), future)
        self.assertIn("example.system-hello", self.client("search"))

    def test_interrupted_rotation_preserves_checkpoint(self):
        self.client("update")
        future = self.checkpoint()
        repo.publish(self.base, [], rotate=True)
        stamp = self.base / "public/metadata/timestamp.json"
        original = stamp.read_bytes()
        stamp.unlink()
        self.client("rotate-root", "2", "--recover-clock", ok=False)
        self.assertTrue((self.directory / "2.root.json").exists())
        self.assertEqual(self.clock.read_bytes(), future)
        stamp.write_bytes(original)
        self.assertIn("root 2", self.client("update", "--recover-clock"))
        self.assertLess(self.clock.read_bytes(), future)

    def test_legacy_cache_and_unsafe_checkpoint(self):
        self.client("update")
        self.clock.chmod(0o666)
        self.assertIn("Unsafe system clock", self.client("search", ok=False))
        self.clock.chmod(0o600)
        self.clock.write_bytes(b"damaged")
        self.assertIn("Invalid repository clock", self.client("update", ok=False))
        self.clock.unlink()
        self.assertIn("Missing or inaccessible", self.client("search", ok=False))
        self.active.write_bytes(self.active.read_bytes().replace(b"clock-v1\n", b""))
        self.client("search")
        self.client("update")
        self.assertTrue(self.clock.exists())
        self.assertIn(b"clock-v1\n", self.active.read_bytes())

    def test_recheck_after_metadata_and_package_transfers(self):
        self.client("update")
        self.client("install", self.first)
        self.client("auto-update", "enable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        active, clock = self.active.read_bytes(), self.clock.read_bytes()
        original = test_live.Quiet.do_GET

        def advance(handler):
            if handler.path.startswith(trigger):
                self.checkpoint()
            return original(handler)

        with mock.patch.object(test_live.Quiet, "do_GET", advance):
            trigger = "/metadata/"
            self.assertIn("clock moved backwards", self.client("auto-update", "check", ok=False))
            self.assertEqual(self.active.read_bytes(), active)
            self.clock.write_bytes(clock)
            trigger = "/pool/"
            self.assertIn("clock moved backwards", self.client("auto-update", "check", ok=False))
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("generation 1.", self.client("check"))
