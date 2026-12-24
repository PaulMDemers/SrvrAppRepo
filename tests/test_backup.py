"""Capture, verify and restore only synthetic local publishers."""
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import backup
import mirror_check
import mirror_keys
import release
import repo


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def promote(base, store, channel):
    n = release.release(base, store, "stage")["generation"]
    release.release(base, store, "promote", n, channel)


class RecoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = root = Path(tmp.name)
        base = root / "profile"
        store = base / "releases"
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)], delegate=["example.hello"])
        promote(base, store, "stable")
        repo.publish(base, [repo.hello(base, 2)])
        promote(base, store, "development")
        promote(base, root / "alternate", "testing")
        release.release(base, store, "renew", channel="stable")
        release.storage_report(base, store, changes={"max_store_mib": 100})
        release.health_report(base, store, results={"stable": {"status": "fresh"}})
        cls.report = backup.create(base, root / "saved", extra=[f"other={root / 'alternate'}"])
        cls.sha = cls.report["sha256"]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.saved = shutil.copytree(self.fixture / "saved", self.root / "saved", symlinks=True)
        self.copy = self.saved / "publisher"

    def cli(self, *args, status=0):
        result = subprocess.run([sys.executable, repo.HERE / "backup.py", *args], capture_output=True,
                                text=True, timeout=90)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_restore_and_next_publication_keep_channel_history(self):
        dest = self.root / "restored"
        result = self.cli("restore", self.saved, dest, "--sha256", self.sha, "--min-generation", "3",
                          "--min-channel", "releases/stable=3", "--min-channel", "stores/other/testing=2",
                          "--require-fresh")
        self.assertEqual(result["generation"], 2)
        self.assertEqual(result["reserved_generation"], 3)
        self.assertEqual(result["stores"]["releases"]["channels"], {"development": 2, "stable": 3})
        self.assertEqual(result["stores"]["stores/other"]["channels"], {"testing": 2})
        restored = dest / "publisher"
        store = restored / "releases"
        self.assertEqual(result["stores"]["releases"]["timestamp_sha256"]["stable"],
                         digest(store / "stable/metadata/timestamp.json"))
        self.assertFalse((store / ".monitor").exists())
        self.assertEqual(release.storage_report(restored, store)["policy"]["max_store_mib"], 100)
        self.assertEqual(backup.inventory(restored)["sha256"], self.sha)
        self.assertFalse((restored / "private/publisher.pem").stat().st_mode & 0o077)
        # Only this isolated test fixture ever publishes from a restored tree.
        repo.publish(restored, [], strict=True)
        self.assertEqual(release.release(restored, store, "stage")["generation"], 4)
        self.assertEqual(release.check_channel(restored, "stable")["generation"], 3)
        self.assertEqual(backup.inventory(self.copy)["sha256"], self.sha)

    def test_drill_never_signs_or_leaves_a_copy(self):
        scratch = self.root / "scratch"
        scratch.mkdir()
        with patch.object(repo, "sign_metadata", side_effect=AssertionError("unexpected signing")), \
                patch.object(repo, "publish", side_effect=AssertionError("unexpected publication")):
            report = backup.recover(self.saved, self.sha, scratch=scratch)
        self.assertEqual(self.report, report)
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertEqual(backup.inventory(self.copy)["sha256"], self.sha)
        self.assertFalse(any(str(self.saved) in str(value) for value in report.values()))

    def test_reject_old_or_modified_backup(self):
        dest = self.root / "new"
        with self.assertRaisesRegex(ValueError, "predates"):
            backup.recover(self.saved, self.sha, destination=dest, minimum_generation=4)
        self.assertFalse(dest.exists())
        result = self.cli("verify", self.saved, "--sha256", "0" * 64, status=1)
        self.assertFalse(result["ok"])
        link = self.copy / "releases/stable"
        link.unlink()
        link.symlink_to("generation-1/public")
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            backup.recover(self.saved, self.sha, destination=dest)
        self.assertFalse(dest.exists())

    def test_reject_linked_and_missing_key_material(self):
        key = self.copy / "private/targets.pem"
        key.unlink()
        key.symlink_to(self.root / "not-a-key")
        with self.assertRaisesRegex(ValueError, "unsupported backup entry"):
            backup.recover(self.saved, self.sha)
        key.unlink()
        with self.assertRaises(OSError):
            backup.create(self.copy, self.root / "broken")
        self.assertFalse((self.root / "broken").exists())

    def test_channel_floor_and_interrupted_drill_leave_no_partial_copy(self):
        scratch = self.root / "drills"
        scratch.mkdir()
        with self.assertRaisesRegex(ValueError, "stale channel"):
            backup.recover(self.saved, self.sha, scratch=scratch, channel_floors=["stores/other/testing=3"])
        self.assertEqual(list(scratch.iterdir()), [])
        with patch.object(backup, "inspect_publisher", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                backup.recover(self.saved, self.sha, scratch=scratch)
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertEqual(backup.inventory(self.copy)["sha256"], self.sha)

    def test_capture_rejects_wrong_signing_key_and_damaged_inactive_generation(self):
        key = self.copy / "private/targets.pem"
        original = key.read_bytes()
        key.write_bytes((self.copy / "private/snapshot.pem").read_bytes())
        with self.assertRaisesRegex(ValueError, "targets key mismatch"):
            backup.create(self.copy, self.root / "bad-key")
        key.write_bytes(original)
        inactive, = (self.copy / "releases/generation-1/public/pool").iterdir()
        inactive.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "archive"):
            backup.create(self.copy, self.root / "bad-archive")
        self.assertFalse((self.root / "bad-archive").exists())

    def test_no_overwrite_or_nested_destination(self):
        with self.assertRaisesRegex(ValueError, "outside the source"):
            backup.create(self.copy, self.copy / "public/saved")
        existing = self.root / "existing"
        existing.mkdir()
        marker = existing / "keep"
        marker.write_bytes(b"safe")
        with self.assertRaises(FileExistsError):
            backup.recover(self.saved, self.sha, destination=existing)
        self.assertEqual(marker.read_bytes(), b"safe")
        self.assertEqual(backup.inventory(self.copy)["sha256"], self.sha)

    def test_superseded_working_archive_is_still_checked(self):
        active = next(iter(repo.read_catalog(self.copy / "private")["packages"].values()))
        old, = [p for p in (self.copy / "public/pool").iterdir()
                if p != self.copy / "public" / active["path"]]
        old.write_bytes(b"incomplete")
        with self.assertRaisesRegex(ValueError, "working archive mismatch"):
            backup.create(self.copy, self.root / "bad-pool")

    def test_external_extras_signer_stays_separate_before_first_stage(self):
        base, vault = self.root / "apps", self.root / "signer"
        repo.initialize(base)
        repo.extras_init(vault, base / "private/publisher.pub")
        package = repo.hello(base, 1)
        repo.publish(base, [package], delegate=["example.hello"], extras_key=vault / "extras.pub",
                     extras_metadata=repo.sign_extras(vault, 1, [package]))
        saved = self.root / "saved-apps"
        report = backup.create(base, saved)
        self.assertTrue(report["external_extras"])
        self.assertEqual(report["stores"], {})
        self.assertFalse(list(saved.rglob("extras.pem")))
        self.assertEqual(report, backup.recover(saved, report["sha256"]))

    def test_expiry_is_distinct_from_damage(self):
        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + timedelta(days=2)

        with patch.object(mirror_check, "datetime", Later), patch.object(backup, "datetime", Later):
            report = backup.recover(self.saved, self.sha)
            self.assertEqual(report["expired"], ["releases/development", "releases/stable",
                                                  "stores/other/testing", "working"])
            with self.assertRaisesRegex(ValueError, "expired"):
                backup.recover(self.saved, self.sha, require_fresh=True)
            with self.assertRaisesRegex(ValueError, "expired timestamp"):
                release.check_channel(self.copy, "stable")

    def test_offline_rotated_system_publisher(self):
        base, vault = self.root / "system", self.root / "offline"
        repo.initialize(base, system=True, offline=True)
        request = base / "request-1.json"
        signed = mirror_keys.sign_root(vault, request, digest(request))
        repo.accept_initial_root(base, signed, digest(signed))
        repo.publish(base, [repo.hello(base, 1)])
        request = repo.request_root(base)
        signed = mirror_keys.sign_root(vault, request, digest(request))
        repo.publish(base, [], rotate=True, signed_root=signed, root_sha256=digest(signed))
        promote(base, base / "releases", "development")
        repo.mirror_tls.initialize(base / "private/tls")
        saved = self.root / "saved-system"
        report = self.cli("create", base, saved)
        self.assertTrue(report["offline_root"])
        self.assertEqual(report["bootstrap_root_sha256"], digest(base / "private/root.json"))
        self.assertEqual(report["root_sha256"], digest(base / "private/roles-2/root.json"))
        self.assertEqual(report["scope"], "system")
        self.assertEqual(report["root_version"], 2)
        self.assertFalse(list(saved.rglob("root.pem")))
        self.assertFalse(list(saved.rglob("server-key.pem")))
        result = self.cli("drill", saved, "--scratch", self.root, "--sha256", report["sha256"])
        self.assertTrue(result["ok"])
