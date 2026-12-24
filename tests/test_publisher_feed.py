"""Exercise authenticated policy delivery through the real HTTPS clients."""
from datetime import timedelta
import unittest
from unittest.mock import patch

import audit
import publisher
import release
import publisher_feed as feeds
import repo

try:
    from . import test_live, test_repo
except ImportError:
    import test_live, test_repo


class ProfileFeedTest(unittest.TestCase):
    setUp = test_repo.RepositoryTest.setUp
    trust = test_repo.RepositoryTest.trust
    cli = test_repo.RepositoryTest.cli
    tls_mirror = test_repo.RepositoryTest.tls_mirror
    installed_mirror = test_repo.RepositoryTest.installed_mirror

    def enroll(self):
        self.url, self.requests = self.installed_mirror()
        self.path = self.public / feeds.NAME
        self.initial = feeds.manage(self.base, origin=self.url)
        self.cli("publisher-policy", self.path, self.initial.digest)
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")

    def revoke(self):
        publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 1))

    def test_automatic_replacement(self):
        self.enroll()
        publisher.change(self.base, "rotate")
        self.revoke()
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        self.assertIn("/publisher.feed", self.requests)
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertNotIn("example.hello", self.cli("revoked"))
        self.cli("rollback", "example.hello", error="Invalid")

    def test_outage_and_replay(self):
        self.enroll()
        self.revoke()
        stamp = self.metadata / "timestamp.json"
        stamp.unlink()
        self.cli("update", error="")
        self.assertIn("example.hello", self.cli("revoked"))
        self.cli("install", self.first, error="trusted publisher")
        signed = self.path.read_bytes()
        for bad in (self.initial.data, signed[:-2] + b"2\n", signed.split(b"\n", 2)[2]):
            self.path.write_bytes(bad)
            self.cli("update", error="publisher feed")
            self.assertIn("example.hello", self.cli("revoked"))

    def test_no_replacement(self):
        self.enroll()
        self.revoke()
        self.cli("auto-update", "check", error="Revoked")
        self.assertIn("example.hello", self.cli("revoked"))

    def test_held_release_and_missing_record(self):
        self.enroll()
        self.cli("hold", "example.hello")
        self.revoke()
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check", error="Revoked")
        self.assertIn("example.hello", self.cli("revoked"))
        self.cli("unhold", "example.hello")
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        saved, = (self.base / "home").rglob("*.policy")
        saved.unlink()
        self.cli("update", error="Missing signed")
        self.cli("verify", self.first, error="trusted publisher")

    def test_interrupted_publication_and_recovery_floor(self):
        origin = "https://apps.example"
        path = self.public / feeds.NAME
        catalog = self.base / "private/catalog.json"
        initial = feeds.manage(self.base, origin=origin)
        prior = catalog.read_bytes()
        with patch.object(feeds, "expose", side_effect=OSError("power loss")), self.assertRaises(OSError):
            self.revoke()
        self.assertEqual(path.read_bytes(), initial.data)
        self.assertEqual(repo.recover(self.base)["publisher_feed"], 2)
        checkpoint = path.read_bytes()
        self.assertIn(b"revoke example.hello", checkpoint)
        catalog.write_bytes(prior)
        with self.assertRaisesRegex(ValueError, "rollback"):
            repo.recover(self.base)
        self.assertEqual(path.read_bytes(), checkpoint)
        digest = repo.Feed(checkpoint, "profile").digest
        latest = feeds.manage(self.base, checkpoint=path, expected=digest)
        self.assertIn(b"revoke example.hello", latest.data)
        self.assertEqual(latest.sequence, 3)

    def test_renewal_health_and_channel_audit(self):
        store = self.base / "releases"
        with patch.object(feeds, "now", return_value=feeds.now() - timedelta(hours=28)):
            initial = feeds.manage(self.base, origin="https://apps.example")
        release.release(self.base, store, "stage")
        release.release(self.base, store, "promote", 1, "stable")
        release.renew_due(self.base, store)
        pin = self.public / feeds.NAME
        renewed = repo.Feed(pin.read_bytes(), "profile").follows(initial)
        self.assertEqual(renewed.sequence, 2)
        self.assertEqual(audit.audit(store / "stable", self.root, pin)["publisher_feed_sha256"], renewed.digest)
        self.assertEqual(release.health_report(self.base, store)["publisher_feed"]["sequence"], 2)
        (self.base / "private" / f"feed-{initial.authority}.pem").unlink()
        alerts = release.health_report(self.base, store)["alerts"]
        self.assertIn("publisher-feed-invalid", [a["code"] for a in alerts])
        next_pin = feeds.manage(self.base, checkpoint=pin, expected=renewed.digest)
        self.assertNotEqual(renewed.authority, next_pin.authority)

    def test_expiry_and_recovery(self):
        url, _ = self.installed_mirror()
        path = self.public / feeds.NAME
        with patch.object(feeds, "now", return_value=feeds.now() - timedelta(days=3)):
            old = feeds.manage(self.base, origin=url)
        self.cli("publisher-policy", path, old.digest, error="Invalid")
        fresh = feeds.manage(self.base, automatic=True)
        self.cli("publisher-policy", path, fresh.digest)
        with self.assertRaisesRegex(ValueError, "digest"):
            feeds.manage(self.base, checkpoint=path, expected=old.digest)
        recovered = feeds.manage(self.base, checkpoint=path, expected=fresh.digest)
        self.assertNotEqual(fresh.authority, recovered.authority)
        self.cli("update", error="publisher feed")
        self.cli("publisher-policy", path, recovered.digest)
        self.cli("update")


class LiveFeedTest(test_live.LiveFixture):
    mirror = test_live.LiveTest.mirror
    provision = test_live.LiveTest.provision

    def test_system_held_emergency_and_authority_recovery(self):
        self.mirror()
        bootstrap = feeds.manage(self.base, origin=self.origin)
        self.key.write_bytes(bootstrap.data)
        self.client("update")
        self.client("install", "--repo", "example.system-hello")
        self.client("auto-update", "enable")
        self.client("hold", "example.system-hello")
        publisher.change(self.base, "revoke", release=("example.system-hello", "1.0.0", 1))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.assertIn("held", self.client("auto-update", "check", ok=False))
        self.assertIn("Revoked", self.client("list"))
        self.assertIn("revision 1", self.version.read_text())
        checkpoint = self.base / "public" / feeds.NAME
        digest = repo.Feed(checkpoint.read_bytes(), "system").digest
        next_pin = feeds.manage(self.base, checkpoint=checkpoint, expected=digest)
        self.assertIn("publisher feed", self.client("update", ok=False))
        self.key.write_bytes(next_pin.data)
        self.client("unhold", "example.system-hello")
        self.client("auto-update", "check")
        self.assertIn("revision 2", self.version.read_text())
        self.key.write_bytes(bootstrap.data)
        self.assertIn("publisher feed", self.client("list", ok=False))

    def test_system_update_persists_policy(self):
        self.mirror()
        initial = feeds.manage(self.base, origin=self.origin)
        self.key.write_bytes(initial.data)
        self.client("update")
        self.client("install", "--repo", "example.system-hello")
        self.client("auto-update", "enable")
        publisher.change(self.base, "rotate")
        publisher.change(self.base, "revoke", release=("example.system-hello", "1.0.0", 1))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.client("auto-update", "check")
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("Revoked", self.client("rollback", ok=False))
        (self.base / "public" / feeds.NAME).write_bytes(initial.data)
        self.assertIn("publisher feed", self.client("update", ok=False))
        (self.volume / "var/srvpkg/repository/publisher.feed").unlink()
        self.client("update", ok=False)
