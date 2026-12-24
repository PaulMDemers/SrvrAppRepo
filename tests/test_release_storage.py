"""Storage reporting and admission controls for disposable release stores."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import release
import release_storage as storage
import repo


def size(path):
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


class ReleaseStorageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = base = Path(tmp.name)
        store = base / "releases"
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)], now=datetime.now(timezone.utc) - timedelta(hours=20),
                     delegate=["example.hello"])
        release.release(base, store, "stage")
        for channel in ("stable", "testing"):
            release.release(base, store, "promote", 1, channel)
        repo.publish(base, [repo.hello(base, 2)])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = shutil.copytree(self.fixture, Path(tmp.name) / "base", symlinks=True)
        self.store = self.base / "releases"
        self.first = self.store / "generation-1"
        self.publisher = self.base / "private/catalog.json"

    def cli(self, *options, status=0):
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, *options]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return json.loads(result.stdout) if result.stdout else result.stderr

    def fill(self, remaining=0):
        # Valid JSON whitespace allows exact byte boundaries without a large test package.
        extra = storage.MIB - size(self.first) - remaining
        self.assertGreaterEqual(extra, 0)
        with (self.first / "catalog.json").open("ab") as f:
            f.write(b" " * extra)

    def test_usage_counts_shared_generation_once_and_matches_file_bytes(self):
        report = self.cli("storage")
        self.assertEqual(report["store_bytes"], size(self.first))
        self.assertEqual(report["active_bytes"], report["store_bytes"])
        self.assertEqual(report["inactive_bytes"], 0)
        self.assertEqual(report["generations"][0]["channels"], ["testing", "stable"])
        self.assertGreaterEqual(report["filesystem_bytes"], report["free_bytes"])
        self.assertFalse((self.store / storage.CONFIG).exists())
        self.cli("stage")
        second = size(self.store / "generation-2")
        report = self.cli("storage")
        self.assertEqual(report["generation_count"], 2)
        self.assertEqual(report["inactive_bytes"], second)
        self.assertEqual(report["store_bytes"], report["active_bytes"] + second)
        self.assertTrue(report["generations"][1]["publisher"])

    def test_persistent_settings_warnings_reset_and_custom_store(self):
        other = self.base / "isolated"
        command = ["--store", other]
        self.cli(*command, "storage-config", "--warn-free-mib", "1000000000")
        self.cli(*command, "stage")
        self.cli(*command, "storage-config", "--max-store-mib", "10")
        report = self.cli(*command, "renew-due")["storage"]
        self.assertEqual(report["status"], "warning")
        self.assertEqual(report["warnings"], ["low-free-space"])
        self.assertEqual(report["policy"]["max_store_mib"], 10)
        self.assertNotIn("generations", report)
        self.assertEqual(self.cli("storage")["policy"], storage.DEFAULTS)
        self.cli(*command, "storage-config", "--reset")
        self.assertNotIn("storage", self.cli(*command, "renew-due"))
        self.assertEqual(self.cli(*command, "renew-due", "--report-storage")["storage"]["policy"], storage.DEFAULTS)

    def test_limit_stops_stage_renewal_and_reviewed_promotion_before_copy(self):
        self.fill()
        self.cli("storage-config", "--max-store-mib", "1")
        report = self.cli("storage", status=1)
        self.assertEqual(report["warnings"], ["store-limit"])
        self.assertEqual(report["available_bytes"], 0)
        prior = self.publisher.read_bytes()
        with patch.object(repo, "check_packages", side_effect=AssertionError("unexpected copy")):
            for args, kwargs in [(("stage",), {}), (("renew",), dict(channel="stable")),
                                 (("promote", 1, "development"), dict(from_channel="stable"))]:
                with self.subTest(action=args), self.assertRaisesRegex(ValueError, "store limit"):
                    release.release(self.base, self.store, *args, **kwargs)
        self.assertEqual(self.publisher.read_bytes(), prior)
        self.assertEqual(release.channel_generation(self.store / "stable"), 1)
        self.assertFalse((self.store / "development").exists())
        self.assertEqual(self.cli("check", "1")["generation"], 1)

    def test_metadata_counts_towards_quota_and_soft_limit_allows_growth(self):
        archive, = (self.first / "public/pool").iterdir()
        self.fill(archive.stat().st_size)
        self.cli("storage-config", "--max-store-mib", "1")
        prior = self.publisher.read_bytes()
        with self.assertRaisesRegex(ValueError, "store limit"):
            release.release(self.base, self.store, "renew", channel="stable")
        self.assertEqual(self.publisher.read_bytes(), prior)
        self.assertFalse((self.store / "generation-3").exists())
        self.fill(1)
        report = self.cli("storage")
        self.assertEqual(report["warnings"], ["near-store-limit"])
        self.cli("storage-config", "--max-store-mib", "2", "--warn-free-mib", "1000000000")
        renewed = self.cli("renew", "stable")
        self.assertEqual(renewed["generation"], 3)
        self.assertEqual(renewed["storage_warnings"], ["low-free-space"])

    def test_warning_thresholds_measure_headroom_above_the_reserve(self):
        policy = dict(max_store_mib=10, min_free_mib=2, warn_free_mib=1)
        mib = storage.MIB
        self.assertEqual(storage.headroom(policy, 3 * mib, 9 * mib - 1), (mib, []))
        self.assertEqual(storage.headroom(policy, 3 * mib - 1, 9 * mib),
                         (mib - 1, ["low-free-space", "near-store-limit"]))
        self.assertEqual(storage.headroom(policy, 2 * mib, 10 * mib),
                         (0, ["free-space-reserve", "store-limit"]))

    def test_worker_reports_reserve_and_preserves_channels(self):
        prior = self.publisher.read_bytes()
        self.cli("storage-config", "--min-free-mib", "1000000000")
        result = self.cli("renew-due", "--gc", "apply", status=1)
        self.assertEqual(result["storage"]["status"], "limit")
        self.assertIn("free-space-reserve", result["storage"]["warnings"])
        self.assertEqual(result["gc"]["reason"], "renewal-error")
        for channel in ("testing", "stable"):
            self.assertIn("free-space reserve", result[channel]["error"])
            self.assertEqual(release.channel_generation(self.store / channel), 1)
        self.assertEqual(self.publisher.read_bytes(), prior)
        self.assertEqual(self.cli("gc")["removed"], [])

    def test_free_space_rechecked_before_reserving_generation(self):
        self.cli("storage-config", "--min-free-mib", "1")
        prior = self.publisher.read_bytes()
        ample = shutil.disk_usage(self.store)
        low = ample._replace(free=storage.MIB - 1)
        with patch.object(storage.shutil, "disk_usage", side_effect=[ample, ample, low]):
            with self.assertRaisesRegex(ValueError, "free-space reserve"):
                release.release(self.base, self.store, "renew", channel="stable")
        self.assertEqual(self.publisher.read_bytes(), prior)
        self.assertFalse((self.store / "generation-3").exists())
        self.assertEqual(release.channel_generation(self.store / "stable"), 1)

    def test_bad_configuration_fails_closed_and_read_only_reports_do_not_initialize(self):
        other = self.base / "missing"
        self.assertIn("initialized", self.cli("--store", other, "storage", status=1))
        self.assertFalse(other.exists())
        for options in ([], ["--min-free-mib", "-1"], ["--reset", "--warn-free-mib", "1"]):
            self.cli("storage-config", *options, status=2)
        path = self.store / storage.CONFIG
        self.assertFalse(path.exists())
        path.write_text('{"max_store_mib": false}')
        self.assertIn("storage settings", self.cli("stage", status=1))
        path.unlink()
        path.symlink_to(self.publisher)
        self.assertIn("unsafe storage policy", self.cli("stage", status=1))
        self.assertFalse((self.store / "generation-2").exists())
        self.cli("storage-config", "--reset")
        self.assertTrue(self.publisher.is_file())

    def test_pending_deletion_still_consumes_space_and_links_are_rejected(self):
        self.cli("stage")
        second = self.store / "generation-2"
        path = self.store / (".gc-2-" + "a" * 64)
        second.rename(path)
        report = self.cli("storage")
        self.assertEqual(report["pending_bytes"], size(path))
        self.assertEqual(report["generation_count"], 1)
        self.assertEqual(report["store_bytes"], size(path) + size(self.first))
        (path / "external").symlink_to(self.publisher)
        self.assertIn("unsafe release file", self.cli("storage", status=1))
