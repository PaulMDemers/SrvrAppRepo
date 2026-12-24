"""Health and alert behavior on isolated release stores."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import mirror_check
import release
import release_monitor as monitor
import repo


def codes(result):
    return {item["code"] for item in result["alerts"]}


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


class MonitoringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = base = Path(tmp.name)
        cls.issued = datetime.now(timezone.utc).replace(microsecond=0)
        store = base / "releases"
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)], delegate=["example.hello"])
        release.release(base, store, "stage")
        release.release(base, store, "promote", 1, "stable")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = shutil.copytree(self.fixture, Path(tmp.name) / "base", symlinks=True)
        self.store = self.base / "releases"
        self.folder = self.store / ".monitor"
        self.log = self.folder / "events.jsonl"
        self.latest = self.folder / "latest.json"

    def cli(self, *args, status=0):
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, *args]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        self.events = [json.loads(line) for line in result.stderr.splitlines()]
        return json.loads(result.stdout)

    def test_health_is_read_only_and_requires_selected_channels(self):
        before = {p: p.lstat().st_mtime_ns for p in self.base.rglob("*")}
        result = self.cli("health", "--full", "--require-channel", "stable")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["channels"]["stable"]["generation"], 1)
        self.assertEqual(result["channels"]["testing"]["status"], "unconfigured")
        result = self.cli("health", "--require-channel", "testing", status=1)
        self.assertEqual(codes(result), {"channel-missing"})
        self.assertEqual(before, {p: p.lstat().st_mtime_ns for p in self.base.rglob("*")})
        self.assertFalse(self.folder.exists())
        missing = self.base / "missing"
        result = self.cli("--store", missing, "health", status=1)
        self.assertEqual(codes(result), {"store-unavailable"})
        self.assertFalse(missing.exists())

    def test_expiry_and_root_warning_and_expired_metadata(self):
        result = self.cli("health", "--warn-hours", "25", "--root-warn-days", "366")
        self.assertEqual(result["status"], "warning")
        self.assertEqual(codes(result), {"metadata-expiring", "root-expiring"})

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + timedelta(days=2)

        with patch.object(release, "datetime", Later), patch.object(mirror_check, "datetime", Later):
            expired = release.health_report(self.base, self.store)
        self.assertIn("metadata-expired", codes(expired))
        self.assertEqual(expired["status"], "error")

    def test_quick_and_full_checks_are_distinct(self):
        archive, = (self.store / "stable/pool").iterdir()
        archive.write_bytes(b"damaged")
        self.assertEqual(self.cli("health")["status"], "ok")
        self.assertIn("channel-invalid", codes(self.cli("health", "--full", status=1)))
        (self.store / "stable").unlink()
        self.assertIn("no-active-channels", codes(self.cli("health", status=1)))

    def test_deduplicated_alerts_and_recovery_across_worker_restarts(self):
        self.assertNotIn("monitor", self.cli("renew-due"))
        self.assertFalse(self.folder.exists())
        command = ["renew-due", "--monitor", "--require-channel", "development", "--gc", "apply"]
        result = self.cli(*command, status=1)
        self.assertEqual(result["monitor"]["status"], "error")
        self.assertEqual(result["gc"], {"status": "skipped", "reason": "channel-missing"})
        self.assertEqual(self.events[0]["transition"], "opened")
        self.assertEqual(self.events[0]["subject"], "development")
        self.cli(*command, status=1)
        self.assertEqual(self.events, [])
        release.release(self.base, self.store, "promote", 1, "development")
        result = self.cli(*command)
        self.assertEqual(result["monitor"]["alerts"], [])
        self.assertEqual(self.events[0]["transition"], "resolved")
        events = lines(self.log)
        self.assertEqual([e["status"] for e in events], ["error", "error", "ok"])
        self.assertEqual(events[-1], json.loads(self.latest.read_bytes()))
        self.assertEqual(events[-1]["operations"]["stable"]["status"], "fresh")
        self.assertFalse(self.folder.stat().st_mode & 0o077)
        self.assertFalse(self.log.stat().st_mode & 0o077)
        self.assertFalse(self.latest.stat().st_mode & 0o077)

    def test_failed_renewal_retains_other_channel_observations_and_redacts_paths(self):
        release.release(self.base, self.store, "promote", 1, "development")
        link = self.store / "development"
        link.unlink()
        link.symlink_to("../private")
        result = self.cli("renew-due", "--monitor", status=1)
        self.assertEqual(result["stable"]["status"], "fresh")
        self.assertEqual(result["monitor"]["channels"]["stable"]["status"], "ok")
        self.assertIn("renewal-failed", codes(result["monitor"]))
        self.assertNotIn(str(self.base), self.log.read_text())
        self.assertNotIn("private", self.log.read_text())
        self.assertEqual(lines(self.log)[0]["operations"]["development"]["status"], "error")

    def test_heartbeat_missing_failed_stale_and_recovered(self):
        health = ["health", "--max-worker-age-minutes", "60"]
        self.assertIn("worker-missing", codes(self.cli(*health, status=1)))
        self.cli("renew-due", "--monitor", "--gc", "apply", "--pin", "999", status=1)
        self.assertIn("collection-failed", codes(lines(self.log)[0]))
        self.assertIn("collection-failed", codes(self.cli("renew-due", "--monitor", status=1)["monitor"]))
        self.assertFalse(self.events)
        self.assertIn("last-pass-failed", codes(self.cli(*health, status=1)))
        previous = json.loads(self.latest.read_bytes())
        previous["timestamp"] = (self.issued - timedelta(hours=2)).isoformat()
        self.latest.write_text(json.dumps(previous))
        self.assertIn("worker-stale", codes(self.cli(*health, status=1)))
        self.cli("renew-due", "--monitor", "--gc", "apply")
        self.assertEqual(self.cli(*health)["status"], "ok")

    def test_rotation_storage_warning_and_recovery(self):
        release.storage_report(self.base, self.store, changes={"warn_free_mib": 1000000000})
        result = self.cli("renew-due", "--monitor")
        self.assertEqual(codes(result["monitor"]), {"low-free-space"})
        self.assertEqual(self.events[0]["severity"], "warning")
        release.storage_report(self.base, self.store, changes={}, reset=True)
        with patch.object(monitor, "MAX_LOG_BYTES", self.log.stat().st_size):
            report = release.health_report(self.base, self.store,
                                           results={"stable": {"status": "fresh"}}, started=0)
        self.assertEqual(report["transitions"][0]["transition"], "resolved")
        self.assertEqual(len(lines(self.log)), 1)
        self.assertEqual(lines(self.folder / "events.jsonl.1")[0]["status"], "warning")

    def test_storage_escalation_is_one_incident(self):
        release.storage_report(self.base, self.store, changes={"warn_free_mib": 1000000000})
        self.cli("renew-due", "--monitor")
        release.storage_report(self.base, self.store, changes={"min_free_mib": 1000000000})
        self.cli("renew-due", "--monitor", status=1)
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.events[0]["transition"], "changed")
        self.assertEqual(self.events[0]["severity"], "error")
        self.assertEqual(self.events[0]["previous_severity"], "warning")

    def test_successful_renewal_logged_and_incomplete_log_rotated(self):
        repo.publish(self.base, [], now=self.issued - timedelta(hours=20))
        release.release(self.base, self.store, "stage")
        release.release(self.base, self.store, "promote", 2, "stable")
        self.assertIn("metadata-expiring", codes(self.cli("health")))
        self.cli("renew-due", "--monitor")
        event, = lines(self.log)
        self.assertEqual(event["operations"]["stable"]["previous_generation"], 2)
        self.assertEqual(event["operations"]["stable"]["generation"], 3)
        self.assertEqual(event["operations"]["stable"]["status"], "renewed")
        self.assertEqual(event["status"], "ok")
        self.assertGreaterEqual(event["duration_ms"], 0)
        with self.log.open("ab") as stream:
            stream.write(b'{"partial"')
        self.cli("renew-due", "--monitor")
        self.assertEqual(len(lines(self.log)), 1)
        self.assertTrue((self.folder / "events.jsonl.1").read_bytes().endswith(b'{"partial"'))

    def test_unusable_log_fails_visibly_without_touching_link_target(self):
        self.folder.mkdir(mode=0o700)
        target = self.base / "sentinel"
        target.write_bytes(b"keep")
        self.log.symlink_to(target)
        result = self.cli("renew-due", "--monitor", status=1)
        self.assertIn("monitor-write-failed", codes(result["monitor"]))
        self.assertEqual(target.read_bytes(), b"keep")
        self.assertFalse(self.latest.exists())
        self.assertEqual(self.events[0]["code"], "monitor-write-failed")

    def test_reject_invalid_monitor_flags_before_renewal(self):
        for flags in (["renew-due", "--warn-hours", "4"], ["health", "--root-warn-days", "0"],
                      ["health", "--max-worker-age-minutes", "-1"]):
            result = subprocess.run([sys.executable, repo.HERE / "release.py", "--base", self.base, *flags],
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 2)
        self.assertFalse(self.folder.exists())
