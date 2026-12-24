"""Shared CA clock and revocation checks on a disposable local TLS mirror."""
from datetime import datetime, timedelta, timezone
import hashlib
import unittest
from unittest import mock

import repo
import test_repo


class CAClockTest(unittest.TestCase):
    cli = test_repo.RepositoryTest.cli
    tls_mirror = test_repo.RepositoryTest.tls_mirror
    switch_profile = test_repo.RepositoryTest.switch_profile
    ca_channel = test_repo.RepositoryTest.ca_channel

    def setUp(self):
        test_repo.RepositoryTest.setUp(self)
        self.url, self.requests = self.ca_channel()
        self.clock = self.store / "clock"

    def future(self):
        stamp = b"2099-01-01T00:00:00Z"
        record = stamp + b"\n" + hashlib.sha256(stamp).hexdigest().encode() + b"\n"
        self.clock.write_bytes(record)
        return record

    def test_regression_blocks_shared_trust_without_affecting_private_ca(self):
        self.cli("update", self.url, self.root)
        self.cli("auto-refresh", "enable")
        before = self.record.read_bytes()
        future = self.future()
        self.requests.clear()
        self.cli("download", "example.hello", self.base / "app", error="clock moved backwards")
        self.cli("auto-refresh", "check", error="clock moved backwards")
        self.cli("update", error="clock moved backwards")
        self.assertIn("example.hello", self.cli("search", "hello"))
        self.switch_profile()
        self.cli("update", self.url, self.root, error="clock moved backwards")
        self.assertEqual(self.requests, [])
        self.cli("update", self.url, self.root, self.ca)
        self.assertEqual(self.record.read_bytes(), before)
        self.assertEqual(self.clock.read_bytes(), future)

    def test_explicit_recovery_requires_fresh_newer_confirmed_bundle(self):
        self.cli("ca-update", "--recover-clock", error="CA update store")
        self.cli("update", self.url, self.root)
        old = self.record.read_bytes()
        future = self.future()
        self.cli("ca-update", "--recover-clock", error="newer CA generation")
        repo.ca_publish(self.base, self.ca, datetime.now(timezone.utc) - timedelta(days=2))
        self.cli("ca-update", "--recover-clock", error="expired timestamp")
        repo.ca_publish(self.base, self.other)
        self.cli("ca-update", "--recover-clock", error="cannot confirm")
        self.assertEqual(self.clock.read_bytes(), future)
        self.assertEqual(self.record.read_bytes(), old)
        repo.ca_publish(self.base, self.ca)
        self.requests.clear()
        self.assertIn("CA generation 4", self.cli("ca-update", "--recover-clock"))
        self.assertLess(self.clock.read_bytes(), future)
        self.assertTrue(self.record.read_bytes().endswith(self.ca.read_bytes()))
        self.assertTrue(all(path.startswith("/trust/") for path in self.requests))
        self.cli("update")

    def test_clock_recovery_cannot_restore_removed_ca_from_image(self):
        alternate, _ = self.tls_mirror(self.other.parent)
        self.env["SSL_CERT_FILE"] = str(self.bundle)
        self.cli("update", alternate, self.root)
        repo.ca_publish(self.base, self.ca)
        self.cli("update", error="TLS handshake")
        self.future()
        repo.ca_publish(self.base, self.ca)
        self.requests.clear()
        self.assertIn("CA generation 3", self.cli("ca-update", "--recover-clock"))
        self.assertFalse(any(path.startswith("/trust/pool/") for path in self.requests))
        self.cli("download", "example.hello", self.base / "app", error="TLS handshake")

    def test_legacy_migration_and_checkpoint_damage(self):
        self.cli("update", self.url, self.root)
        self.record.write_bytes(self.record.read_bytes().removeprefix(b"clock-v1\n"))
        self.clock.unlink()
        self.cli("update")
        self.assertTrue(self.record.read_bytes().startswith(b"clock-v1\n"))
        self.assertEqual(self.clock.stat().st_mode, self.record.stat().st_mode)
        self.clock.write_bytes(b"damaged")
        self.cli("update", error="Invalid repository clock")
        self.clock.unlink()
        self.cli("update", error="Missing or inaccessible")
        self.cli("ca-update", "--recover-clock", error="newer CA generation")
        repo.ca_publish(self.base, self.bundle)
        self.cli("ca-update", "--recover-clock")
        self.assertTrue(self.clock.exists())

    def test_recheck_after_transport_confirmation(self):
        self.cli("update", self.url, self.root)
        active = self.record.read_bytes()
        repo.ca_publish(self.base, self.ca)
        original = test_repo.QuietHandler.do_GET

        def advance(handler):
            if handler.path.startswith("/trust/pool/"):
                self.future()
            return original(handler)

        with mock.patch.object(test_repo.QuietHandler, "do_GET", advance):
            self.cli("update", error="clock moved backwards")
        self.assertEqual(self.record.read_bytes(), active)

    def test_no_recovery_without_an_image_policy(self):
        self.env.pop("SRVPKG_TEST_CA_POLICY")
        self.cli("ca-update", "--recover-clock", error="No CA update policy")
        self.assertEqual(self.requests, [])
