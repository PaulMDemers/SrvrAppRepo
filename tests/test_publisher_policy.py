"""Exercise the package pin across repository, host, and native clients."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import audit
import backup
import publisher
import release
import repo

try:
    from . import test_live, test_repo, test_system
except ImportError:
    import test_live, test_repo, test_system


class PolicyTest(unittest.TestCase):
    setUp = test_repo.RepositoryTest.setUp
    trust = test_repo.RepositoryTest.trust
    cli = test_repo.RepositoryTest.cli

    def apply(self, policy, error=None):
        path = self.base / "policy"
        path.write_bytes(policy.data)
        self.cli("publisher-policy", path, policy.digest, error=error)

    tls_mirror = test_repo.RepositoryTest.tls_mirror
    installed_mirror = test_repo.RepositoryTest.installed_mirror

    def test_rotation_preserves_scheduled_update_consent(self):
        self.installed_mirror()
        self.cli("auto-refresh", "enable")
        self.cli("auto-update", "enable", "example.hello")
        self.apply(publisher.change(self.base, "rotate"))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("auto-update", "check")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.assertIn("enabled", self.cli("auto-update", "status", "example.hello"))

    def test_profile_rotation_and_rollback(self):
        self.trust()
        self.cli("install", self.first)
        unlisted = repo.hello(self.base, 5)
        first = publisher.change(self.base, "rotate")
        self.apply(first)
        self.apply(first)
        self.cli("verify", self.first)
        self.cli("verify", unlisted, error="trusted publisher")
        with self.assertRaises(subprocess.CalledProcessError):
            repo.publish(self.base, [unlisted])
        second = repo.hello(self.base, 2)
        repo.publish(self.base, [second])
        self.cli("update", self.origin, self.root)
        self.cli("install", "--repo", "example.hello")
        self.assertIn("1.0.0-2", self.cli("list"))
        rotated = publisher.change(self.base, "rotate")
        self.apply(rotated)
        self.cli("verify", self.first)
        self.cli("verify", second)
        self.cli("verify", repo.hello(self.base, 3))
        self.apply(first, "rollback or fork")
        revoked = publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 1))
        self.apply(revoked)
        self.cli("verify", self.first, error="trusted publisher")
        self.cli("rollback", "example.hello", error="Invalid")
        self.assertIn("1.0.0-2", self.cli("list"))

    def test_emergency_revoke_cache_and_repair(self):
        self.trust()
        self.cli("update", self.origin, self.root)
        self.cli("cache", "example.hello")
        self.cli("install", self.first)
        policy = publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 1))
        self.apply(policy)
        self.cli("install", "--offline", "example.hello", error="trusted publisher")
        self.cli("install", self.first, error="trusted publisher")
        def lookup():
            return subprocess.run([repo.OS / "build/tools/srvapp-host", "inspect", "example.hello"],
                                  capture_output=True, env=self.env, timeout=10)
        self.assertEqual(lookup().returncode, 1)
        self.cli("install", repo.hello(self.base, 2))
        self.assertEqual(lookup().returncode, 0)
        self.assertIn("1.0.0-2", self.cli("list"))

    def test_invalid_or_untrusted_policy(self):
        original = publisher.change(self.base, "export")
        self.apply(original, "Trust the original")
        self.trust()
        self.cli("publisher-policy", self.base / "policy", "0" * 64, error="Invalid")
        for raw in (original.data[:-1], original.data + b"revoke bad 0 1\n",
                    original.data + b"rotate " + original.owner.encode() + b"\n",
                    original.data + b"keep " + b"a" * 64 + b"\n",
                    original.data.replace(b"profile", b"system"), b"x" * 65537):
            with self.assertRaises(ValueError):
                repo.Policy(raw, "profile")
            path = self.base / "invalid"
            path.write_bytes(raw)
            self.cli("publisher-policy", path, hashlib.sha256(raw).hexdigest(), error="Invalid")

    def test_independent_channel_retained_during_rotation(self):
        store = self.base / "releases"
        release.release(self.base, store, "stage")
        release.release(self.base, store, "promote", 1, "stable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        policy = publisher.change(self.base, "rotate")
        self.assertEqual(len(policy.kept), 2)
        release.release(self.base, store, "renew", channel="stable")
        publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 2))
        latest = publisher.change(self.base, "rotate")
        self.assertIn(("example.hello", "1.0.0", "2"), latest.revoked)
        repo.publish(self.base, [repo.hello(self.base, 3)])

    def test_channels_audit_and_backup(self):
        store = self.base / "releases"
        release.release(self.base, store, "stage")
        release.release(self.base, store, "promote", 1, "stable")
        policy = publisher.change(self.base, "rotate")
        (self.base / "private/publisher.pem").unlink()
        release.release(self.base, store, "renew", channel="stable")
        pin = self.base / "policy"
        pin.write_bytes(policy.data)
        audit.audit(store / "stable", self.root, pin)
        policy = publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 1))
        pin.write_bytes(policy.data)
        health = release.health_report(self.base, store)
        self.assertEqual(health["channels"]["stable"]["reason"], "package-revoked")
        self.assertEqual(health["publisher_policy_sha256"], policy.digest)
        with self.assertRaisesRegex(ValueError, "revoked"):
            release.release(self.base, store, "renew", channel="stable")
        with self.assertRaises(ValueError):
            audit.audit(store / "stable", self.root, pin)
        self.first.unlink()
        repacked = repo.hello(self.base, 1)
        with self.assertRaises(subprocess.CalledProcessError):
            repo.publish(self.base, [repacked])
        repo.publish(self.base, [repo.hello(self.base, 2)])
        release.release(self.base, store, "stage")
        release.release(self.base, store, "promote", 3, "stable")
        audit.audit(store / "stable", self.root, pin)
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp) / "backup"
            report = backup.create(self.base, saved)
            self.assertEqual(report["publisher_policy_sha256"], policy.digest)
            with self.assertRaisesRegex(ValueError, "policy differs"):
                backup.recover(saved, report["sha256"], policy_sha256="0" * 64)


class LivePolicyTest(test_live.LiveFixture):
    def test_system_rotation_revoke_and_repair(self):
        repo.publish(self.base, [self.first])
        self.client("install", self.first)
        self.key.write_bytes(publisher.change(self.base, "rotate").data)
        self.client("check")
        self.client("install", repo.hello(self.base, 2))
        for revision in (1, 2):
            policy = publisher.change(self.base, "revoke", release=("example.system-hello", "1.0.0", revision))
            self.key.write_bytes(policy.data)
            self.assertIn("Revoked", self.client("rollback", ok=False))
        self.assertIn("Revoked", self.client("check", ok=False))
        self.client("install", repo.hello(self.base, 3))
        self.assertIn("1.0.0-3", self.client("check"))


class ImagePolicyTest(unittest.TestCase):
    setUp = test_system.SystemTest.setUp
    install = test_system.SystemTest.install

    def test_system_image_owner_and_policy_floor(self):
        self.install()
        original = self.key
        self.key = self.base / "pin"
        self.key.write_bytes(publisher.change(self.base, "rotate").data)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.assertIn("1.0.0-2", self.install())
        self.key.write_bytes(publisher.change(self.base, "revoke",
                                             release=("example.system-hello", "1.0.0", 1)).data)
        self.install()
        with self.assertRaises(subprocess.CalledProcessError):
            repo.system_tool(self.store, self.key, "rollback")
        self.key = original
        with self.assertRaisesRegex(ValueError, "pinned source"):
            self.install()
