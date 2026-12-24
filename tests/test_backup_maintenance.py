"""Exercise replica verification and deletion on disposable ciphertext fixtures."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import backup_maintenance as job
import backup_replica
import backup_state as records


class MaintenanceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.folder, self.directory, self.local = (root / n for n in ("remote", "receipts", "local"))
        for path in self.folder, self.directory, self.local:
            path.mkdir(mode=0o700)
        self.now = datetime.now(timezone.utc) - timedelta(hours=1)
        self.names = [records.snapshot_id(self.now - timedelta(hours=h)) for h in (96, 72, 48, 24, 1)]
        self.publisher = "a" * 64
        self.config = dict(directory=str(self.folder), first=self.names[0], latest=self.names[-1],
                           target=backup_replica.target(self.folder, initialize=True), recipient="age1" + "q" * 58)
        for n, name in enumerate(self.names, 1):
            data = f"opaque-{n}".encode()
            obj = self.obj(name)
            obj.write_bytes(data)
            obj.chmod(0o600)
            coverage = dict(generation=n, scope="profile", root_version=1, root_sha256="c" * 64,
                            working_timestamp_sha256="d" * 64, bootstrap_root_sha256="c" * 64,
                            stores={"releases": dict(channels={"stable": n}, timestamp_sha256={"stable": "e" * 64})})
            saved = dict(id=name, schema=1, sha256="b" * 64, publisher_sha256=self.publisher,
                         reserved_generation=n, recipient=self.config["recipient"], target=self.config["target"],
                         verified=True, encrypted_bytes=len(data), encrypted_sha256=hashlib.sha256(data).hexdigest(),
                         coverage=coverage)
            records.save(self.receipt(name), saved)
        stamp = (self.now - timedelta(hours=1)).isoformat()
        summary = dict(id=self.names[-1], timestamp=stamp, reserved_generation=5, sha256="b" * 64)
        records.save(self.directory / (self.names[-1] + ".json"),
                     dict(summary, schema=1, publisher_sha256=self.publisher, drilled_at=stamp, **coverage))
        (self.local / self.names[-1]).mkdir(mode=0o700)
        (self.local / self.names[-1] / "publisher").mkdir(mode=0o700)
        records.save(self.directory / records.STATE,
                     dict(schema=1, destination=str(self.local), publisher_sha256=self.publisher,
                          replication=self.config, backup=summary, drill=dict(id=self.names[-1], timestamp=stamp)))
        self.command = [str(Path(job.__file__)), str(self.folder), "--records", str(self.directory)]

    def obj(self, name):
        return self.folder / (name + ".tar.age")

    def receipt(self, name):
        return self.directory / ("replica-" + name + ".json")

    def check(self, **options):
        with patch.object(job, "utcnow", return_value=self.now):
            return job.run(self.folder, self.directory, **options)

    def alerts(self):
        report = dict(publisher_sha256=self.publisher, alerts=[])
        records.health(self.directory, self.now, report, 1000, 1000)
        return {entry["code"] for entry in report["alerts"]}

    def test_preview_retirement_age_count_pin_and_unmanaged_file(self):
        unrelated = self.folder / "manual.tar.age"
        unrelated.write_bytes(b"untouched")
        first, second, third, fourth, latest = self.names
        opts = dict(keep=2, min_age_hours=48, pins=[second])
        plan = self.check(**opts)
        self.assertEqual(plan["verified_count"], 5)
        self.assertEqual(plan["candidates"], [first, third])
        self.assertEqual(plan["removed"], [])
        self.assertTrue(all(self.obj(n).exists() for n in self.names))
        result = self.check(**opts, force=True, prune=True)
        self.assertEqual(result["removed"], [first, third])
        for name in (first, third):
            self.assertFalse(self.obj(name).exists())
            self.assertFalse(self.receipt(name).exists())
            self.assertTrue((self.directory / ("retired-" + self.receipt(name).name)).exists())
        self.assertEqual(unrelated.read_bytes(), b"untouched")
        self.assertEqual(self.check(force=True)["verified_count"], 3)
        self.assertTrue(all(self.obj(n).exists() for n in (second, fourth, latest)))
        self.assertFalse(self.alerts())

    def test_same_size_corruption_blocks_all_deletion_and_retries(self):
        self.check()
        damaged = self.obj(self.names[-2])
        original = damaged.read_bytes()
        damaged.write_bytes(b"!" * len(original))
        result = self.check(keep=1, min_age_hours=0, force=True, prune=True)
        self.assertEqual(result["phase"], "verification")
        self.assertIn("fingerprint", result["error"])
        self.assertTrue(all(self.obj(n).exists() for n in self.names))
        self.assertEqual(self.alerts(), {"replica-verification-failed"})
        damaged.write_bytes(original)
        self.assertEqual(self.check()["status"], "completed")
        self.assertFalse(self.alerts())

    def test_older_receipts_and_locally_retained_copies_protected(self):
        first, second = self.names[:2]
        old = records.read(self.receipt(first))
        del old["coverage"]
        records.save(self.receipt(first), old)
        current = records.read(self.receipt(second))
        records.save(self.directory / (second + ".json"), current | current["coverage"])
        result = self.check(keep=1, min_age_hours=0, prune=True)
        self.assertEqual(result["removed"], self.names[2:-1])
        self.assertTrue(self.obj(first).exists())
        self.assertTrue(self.obj(second).exists())

    def test_replacement_must_cover_channel_history(self):
        path = self.receipt(self.names[0])
        saved = records.read(path)
        saved["coverage"]["stores"]["releases"]["channels"]["stable"] = 6
        records.save(path, saved)
        result = self.check(keep=1, min_age_hours=0, prune=True)
        self.assertEqual(result["phase"], "retention")
        self.assertIn("releases/stable", result["error"])
        self.assertEqual(self.alerts(), {"replica-retention-failed"})
        self.assertTrue(all(self.obj(n).exists() for n in self.names))

    def test_current_release_history_conflict_stops_verification(self):
        latest = self.receipt(self.names[-1])
        saved = records.read(latest)
        saved["coverage"]["stores"] = {}
        records.save(latest, saved)
        result = self.check(keep=1, min_age_hours=0, prune=True)
        self.assertIn("history conflicts", result["error"])
        self.assertEqual(result["phase"], "verification")
        self.assertTrue(all(self.obj(n).exists() for n in self.names))

    def test_missing_copy_receipt_and_foreign_binding_fail_closed(self):
        self.check()
        path = self.receipt(self.names[0])
        saved = records.read(path)
        for change in (dict(verified=False), dict(target="0" * 32), dict(publisher_sha256="0" * 64)):
            records.save(path, saved | change)
            self.assertEqual(self.check(force=True)["phase"], "verification")
        records.save(path, saved)
        self.obj(self.names[0]).unlink()
        self.assertEqual(self.check()["phase"], "verification")
        path.unlink()
        self.assertIn("missing replica receipt", self.check()["error"])

    def test_switched_target_and_linked_blob_fail_closed(self):
        marker = self.folder / backup_replica.MARKER
        expected = marker.read_bytes()
        marker.write_bytes(b"0" * 32 + b"\n")
        self.assertIn("target changed", self.check()["error"])
        marker.write_bytes(expected)
        path = self.obj(self.names[1])
        path.rename(self.root / "elsewhere")
        path.symlink_to(self.root / "elsewhere")
        self.assertEqual(self.check(prune=True, keep=1, min_age_hours=0)["phase"], "verification")
        self.assertTrue(self.obj(self.names[0]).exists())

    def test_interrupted_retirement_stops_for_review(self):
        with patch.object(Path, "unlink", side_effect=OSError("remote read-only")):
            result = self.check(keep=1, min_age_hours=0, prune=True)
        self.assertEqual(result["phase"], "retention")
        self.assertTrue(all(self.obj(n).exists() for n in self.names))
        self.assertIn("interrupted", self.check()["error"])

    def test_completed_removal_survives_interrupted_status_write(self):
        self.check()
        with patch.object(records, "save", side_effect=OSError("full")), self.assertRaises(OSError):
            self.check(keep=4, min_age_hours=0, prune=True, force=True)
        self.assertFalse(self.obj(self.names[0]).exists())
        self.assertEqual(self.check(force=True)["verified_count"], 4)

    def test_no_removal_if_local_copy_still_exists_without_receipt(self):
        (self.local / self.names[1]).mkdir(mode=0o700)
        result = self.check(keep=1, min_age_hours=0, prune=True)
        self.assertIn("local backup still present", result["error"])
        self.assertTrue(all(self.obj(n).exists() for n in self.names))

    def test_unhealthy_scheduler_blocks_pruning_and_unknown_pin_refused(self):
        path = self.directory / records.STATE
        records.save(path, records.read(path) | dict(failure="replication"))
        self.assertIn("healthy", self.check(prune=True, keep=1, min_age_hours=0)["error"])
        self.assertIn("unknown", self.check(pins=["absent"])["error"])
        self.assertTrue(all(self.obj(n).exists() for n in self.names))

    def test_verification_cadence_and_health(self):
        self.assertEqual(self.check(interval_hours=2)["status"], "completed")
        self.now += timedelta(hours=1)
        self.assertEqual(self.check(interval_hours=2)["status"], "not-due")
        self.now += timedelta(hours=8)
        self.assertIn("replica-verification-stale", self.alerts())
        self.assertEqual(self.check(interval_hours=2)["status"], "completed")
        self.assertFalse(self.alerts())
        self.now -= timedelta(hours=1)
        self.assertEqual(self.alerts(), {"replica-verification-clock-ahead"})
        with self.assertRaisesRegex(ValueError, "future"):
            self.check(force=True)

    def test_cli_persists_and_invalid_arguments_rejected(self):
        def cli(*args):
            return subprocess.run([sys.executable, *self.command, *args], capture_output=True, text=True, timeout=10)

        self.assertEqual(json.loads(cli().stdout)["status"], "completed")
        self.assertEqual(json.loads(cli().stdout)["status"], "not-due")
        self.assertTrue(json.loads(cli("--force").stdout)["dry_run"])
        for args in [("--keep", "0"), ("--min-age-hours", "-1"), ("--interval-hours", "0"),
                     ("--force", "--every-minutes", "1"), ("--pru",)]:
            self.assertEqual(cli(*args).returncode, 2)
        self.assertTrue(all(self.obj(n).exists() for n in self.names))

    def test_foreground_poll_and_concurrent_scheduler(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.check()
        finally:
            os.close(fd)
        output = io.StringIO()

        def advance(seconds):
            self.now += timedelta(seconds=seconds)
            if len(output.getvalue().splitlines()) >= 3:
                raise KeyboardInterrupt

        with patch.object(sys, "argv", [*self.command, "--every-minutes", "60", "--interval-hours", "2"]), \
                patch.object(job, "utcnow", lambda: self.now), patch.object(job.time, "sleep", advance), \
                redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            job.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()],
                         ["completed", "not-due", "completed"])
