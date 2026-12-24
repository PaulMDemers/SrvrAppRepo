"""Scheduled capture, drill and retirement against disposable publishers only."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import backup
import backup_schedule as schedule
import backup_state
import release
import repo


class ScheduledBackupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = base = Path(tmp.name)
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)])
        release.release(base, base / "releases", "stage")
        release.release(base, base / "releases", "promote", 1, "stable")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = shutil.copytree(self.fixture, self.root / "publisher", symlinks=True)
        self.dest, self.records, self.scratch = [self.root / n for n in ("saved", "receipts", "drills")]
        for path in (self.dest, self.records, self.scratch):
            path.mkdir(mode=0o700)
        self.state = self.records / backup_state.STATE
        self.now = datetime.now(timezone.utc) - timedelta(hours=6)
        self.command = [str(repo.HERE / "backup_schedule.py"), str(self.base), str(self.dest),
                        "--records", str(self.records), "--scratch", str(self.scratch)]

    def run_due(self, **options):
        with patch.object(schedule, "utcnow", return_value=self.now):
            return schedule.run(self.base, self.dest, self.records, self.scratch, **options)

    def health(self, *args, status=0, monitor=False):
        action = ["renew-due", "--monitor"] if monitor else ["health"]
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, *action,
                   "--backup-records", self.records, *args]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        self.events = [json.loads(line) for line in result.stderr.splitlines()]
        report = json.loads(result.stdout)
        if monitor:
            report = report["monitor"]
        self.codes = {item["code"] for item in report["alerts"]}
        return report

    def test_persistent_schedule_receipt_and_health(self):
        self.health(status=1)
        self.assertIn("backup-missing", self.codes)
        self.assertFalse(self.state.exists())
        first = json.loads(subprocess.check_output([sys.executable, *self.command], timeout=60))
        self.assertEqual(first["status"], "completed")
        name = first["backup"]["id"]
        self.assertEqual(name, first["drill"]["id"])
        self.assertEqual(list(self.scratch.iterdir()), [])
        receipt = self.records / (name + ".json")
        self.assertFalse(receipt.stat().st_mode & 0o077)
        self.assertEqual(json.loads(receipt.read_bytes())["sha256"], first["backup"]["sha256"])
        report = backup.recover(self.dest / name, first["backup"]["sha256"])
        self.assertEqual(report["stores"]["releases"]["channels"], {"stable": 1})
        second = json.loads(subprocess.check_output([sys.executable, *self.command], timeout=60))
        self.assertEqual(second["status"], "not-due")
        self.assertEqual(self.health()["backup"]["drill_id"], name)
        self.assertFalse(self.codes)

    def test_foreground_rechecks_due_time(self):
        output = io.StringIO()

        def advance(seconds):
            self.assertEqual(seconds, 3600)
            self.now += timedelta(seconds=seconds)
            if len(output.getvalue().splitlines()) == 3:
                raise KeyboardInterrupt

        argv = [*self.command, "--interval-hours", "2", "--every-minutes", "60"]
        with patch.object(sys, "argv", argv), redirect_stdout(output), \
                patch.object(schedule, "utcnow", lambda: self.now), patch.object(schedule.time, "sleep", advance), \
                self.assertRaises(KeyboardInterrupt):
            schedule.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()],
                         ["completed", "not-due", "completed"])

    def test_drill_failure_defers_removal_and_retry_clears_alert(self):
        opts = dict(interval_hours=1, min_age_hours=0, keep=1, prune=True)
        first = self.run_due(**opts)
        old = first["backup"]["id"]
        self.now += timedelta(hours=1)
        with patch.object(backup, "recover", side_effect=OSError("scratch full")):
            failed = self.run_due(**opts)
        self.assertEqual(failed["phase"], "drill")
        self.assertEqual(failed["drill"], first["drill"])
        self.assertTrue((self.dest / old).is_dir())
        self.health(status=1, monitor=True)
        self.assertEqual(self.codes, {"restore-drill-failed"})
        self.assertEqual(self.events[0]["transition"], "opened")
        self.health(status=1, monitor=True)
        self.assertFalse(self.events)
        with patch.object(backup, "create", side_effect=AssertionError("must retry same drill")):
            retried = self.run_due(**opts)
        self.assertEqual(retried["status"], "completed")
        self.assertFalse(retried["captured"])
        self.assertEqual(retried["drill"]["id"], failed["backup"]["id"])
        self.assertEqual(retried["retention"]["removed"], [old])
        self.assertFalse((self.dest / old).exists())
        self.health(monitor=True)
        self.assertEqual(self.events[0]["transition"], "resolved")

    def test_preview_minimum_age_pins_and_unmanaged_copies(self):
        opts = dict(interval_hours=1, min_age_hours=2, keep=1)
        unrelated = self.dest / "manual"
        unrelated.mkdir()
        a = self.run_due(**opts)["backup"]["id"]
        self.now += timedelta(hours=1)
        b = self.run_due(**opts)["backup"]["id"]
        self.now += timedelta(hours=1)
        preview = self.run_due(**opts)
        self.assertEqual(preview["retention"]["candidates"], [a])
        self.assertEqual(preview["retention"]["removed"], [])
        self.now += timedelta(hours=1)
        applied = self.run_due(**opts, pins=[a], prune=True)
        self.assertEqual(applied["retention"]["removed"], [b])
        self.assertTrue((self.dest / a).is_dir())
        self.assertTrue(unrelated.is_dir())

    def test_stale_ages_and_capture_failure_do_not_erase_last_success(self):
        first = self.run_due()
        self.health("--max-backup-age-hours", "2", status=1)
        self.assertEqual(self.codes, {"backup-stale"})
        self.health("--max-drill-age-hours", "2", status=1)
        self.assertEqual(self.codes, {"restore-drill-stale"})
        self.now += timedelta(hours=1)
        with patch.object(backup, "create", side_effect=OSError("disk full")):
            failed = self.run_due(interval_hours=1)
        self.assertEqual(failed["phase"], "backup")
        self.assertEqual(failed["backup"], first["backup"])
        self.health(status=1)
        self.assertEqual(self.codes, {"backup-failed"})

    def test_changed_candidate_stops_retirement(self):
        opts = dict(interval_hours=1, keep=1, min_age_hours=0, prune=True)
        name = self.run_due(**opts)["backup"]["id"]
        changed = self.dest / name / "publisher/private/catalog.json"
        changed.write_bytes(b"broken")
        self.now += timedelta(hours=1)
        result = self.run_due(**opts)
        self.assertEqual(result["phase"], "retention")
        self.assertTrue(changed.exists())
        self.health(status=1)
        self.assertIn("backup-retention-failed", self.codes)

    def test_replacement_must_cover_previous_channels(self):
        opts = dict(interval_hours=1, keep=1, min_age_hours=0, prune=True)
        first = self.run_due(**opts)
        (self.base / "releases/stable").unlink()
        self.now += timedelta(hours=1)
        failed = self.run_due(**opts)
        self.assertEqual(failed["phase"], "retention")
        self.assertIn("releases/stable", failed["error"])
        self.assertTrue((self.dest / first["backup"]["id"]).is_dir())

    def test_missing_protected_copy_cannot_count_toward_retention(self):
        opts = dict(interval_hours=1, keep=2, min_age_hours=0, prune=True)
        first = self.run_due(**opts)["backup"]["id"]
        self.now += timedelta(hours=1)
        missing = self.run_due(**opts)["backup"]["id"]
        (self.dest / missing).rename(self.root / "disconnected")
        self.now += timedelta(hours=1)
        result = self.run_due(**opts)
        self.assertEqual(result["phase"], "retention")
        self.assertTrue((self.dest / first).exists())

    def test_stale_publisher_cannot_leave_repeated_untracked_copies(self):
        path = self.base / "private/catalog.json"
        original = path.read_bytes()
        path.write_text(json.dumps(dict(json.loads(original), reserved_version=2)))
        first = self.run_due()["backup"]
        path.write_bytes(original)
        self.now += timedelta(hours=1)
        result = self.run_due(interval_hours=1)
        self.assertEqual(result["phase"], "backup")
        self.assertEqual(result["backup"], first)
        self.assertEqual(list(self.dest.iterdir()), [self.dest / first["id"]])

    def test_future_timestamp_and_missing_receipt(self):
        self.now = datetime.now(timezone.utc) + timedelta(hours=1)
        item = self.run_due()["backup"]
        self.health(status=1)
        self.assertEqual(self.codes, {"backup-clock-ahead", "restore-drill-clock-ahead"})
        (self.records / (item["id"] + ".json")).unlink()
        self.health(status=1)
        self.assertIn("backup-record-invalid", self.codes)

    def test_interrupted_drill_retried_after_restart(self):
        with patch.object(backup, "recover", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_due()
        self.health(status=1)
        self.assertIn("restore-drill-missing", self.codes)
        with patch.object(backup, "create", side_effect=AssertionError("duplicate backup")):
            result = self.run_due()
        self.assertEqual(result["status"], "completed")
        self.health()
        self.assertFalse(self.codes)

    def test_interrupted_receipt_write_stops_repeated_capture(self):
        with patch.object(backup_state, "save", side_effect=OSError("records full")):
            with self.assertRaisesRegex(OSError, "records full"):
                self.run_due()
        copies = list(self.dest.iterdir())
        self.assertEqual(len(copies), 1)
        self.now += timedelta(hours=1)
        with patch.object(backup, "create", side_effect=AssertionError("duplicate backup")):
            result = self.run_due()
        self.assertEqual(result["phase"], "backup")
        self.assertIn("interrupted capture", result["error"])
        self.assertEqual(list(self.dest.iterdir()), copies)
        self.health(status=1)
        self.assertIn("backup-failed", self.codes)

    def test_invalid_records_and_overlapping_paths(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            schedule.run(self.base, self.dest, self.dest, self.scratch)
        with self.assertRaisesRegex(ValueError, "separate"):
            schedule.run(self.base, self.base / "public", self.records, self.scratch)
        with self.assertRaises(ValueError):
            self.run_due(keep=0)
        self.state.symlink_to(self.base / "private/catalog.json")
        with self.assertRaises(ValueError):
            self.run_due()
        self.health(status=1)
        self.assertEqual(self.codes, {"backup-record-invalid"})
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_concurrent_pass_refused(self):
        fd = os.open(self.records, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.run_due()
        finally:
            os.close(fd)
        self.assertEqual(list(self.dest.iterdir()), [])
