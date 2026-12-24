"""Use disposable publishers, local mounts and temporary native age identities."""
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import backup_maintenance as maintenance
import backup_replica as replica
import backup_schedule as schedule
import backup_state
import publisher
import publisher_feed as feeds
import release
import repo


class ReplicaGuardTest(unittest.TestCase):
    def test_reject_outside_paths_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, link in (("publisher/../escape", None), ("/absolute", None),
                               ("publisher/stable", "../../other")):
                with self.subTest(name=name), io.BytesIO() as image:
                    with tarfile.open(fileobj=image, mode="w") as tar:
                        item = tarfile.TarInfo(name)
                        if link:
                            item.type = tarfile.SYMTYPE
                            item.linkname = link
                        tar.addfile(item)
                    image.seek(0)
                    with self.assertRaises(ValueError):
                        replica.unpack(image, root)
                    self.assertFalse(list(root.iterdir()))

    def test_target_marker_never_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with self.assertRaises(ValueError):
                replica.target(folder)
            marker = replica.target(folder, initialize=True)
            with self.assertRaises(FileExistsError):
                replica.target(folder, initialize=True)
            self.assertEqual(replica.target(folder), marker)

    def test_private_identity_as_recipient_rejected_before_work(self):
        with self.assertRaisesRegex(ValueError, "public recipient"):
            schedule.run(Path("."), Path("."), Path("."), Path("."),
                         replica_dir=Path("."), recipient="AGE-SECRET-KEY-1INVALID")


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "install age for encrypted replica tests")
class ReplicaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = base = Path(tmp.name)
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)])
        release.release(base, base / "releases", "stage")
        release.release(base, base / "releases", "promote", 1, "stable")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.local, self.records, self.scratch, self.remote = [self.root / key for key in
                                                              ("local", "records", "scratch", "remote")]
        for path in (self.local, self.records, self.scratch, self.remote):
            path.mkdir(mode=0o700)
        self.identity = self.root / "recovery.key"
        self.public = self.key(self.identity)
        self.now = datetime.now(timezone.utc) - timedelta(hours=4)
        self.cli("init", self.remote)

    def key(self, path):
        subprocess.run(["age-keygen", "-o", path], check=True, capture_output=True)
        return subprocess.check_output(["age-keygen", "-y", path], text=True).strip()

    def run_due(self, **changes):
        options = dict(interval_hours=1, min_age_hours=0, keep=1, prune=True,
                       recipient=self.public, replica_dir=self.remote)
        with patch.object(schedule, "utcnow", return_value=self.now):
            return schedule.run(self.base, self.local, self.records, self.scratch, **(options | changes))

    def cli(self, *args, status=0):
        proc = subprocess.run([sys.executable, repo.HERE / "backup_replica.py", *args],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, status, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def alerts(self):
        report = release.health_report(self.base, self.base / "releases", backup_records=self.records)
        return {entry["code"] for entry in report["alerts"]}

    def receipt(self, name):
        return self.records / ("replica-" + name + ".json")

    def test_policy_only_change_captured_and_checked_off_site(self):
        self.base = shutil.copytree(self.base, self.root / "publisher", symlinks=True)
        first = feeds.manage(self.base, origin="https://updates.example")
        old = self.run_due()["replica_id"]
        self.now += timedelta(minutes=1)
        self.assertEqual(self.run_due()["status"], "not-due")
        publisher.change(self.base, "revoke", release=("example.hello", "1.0.0", 1))
        report = self.run_due()
        self.assertTrue(report["captured"])
        name = report["replica_id"]
        trust = json.loads(self.receipt(name).read_bytes())["coverage"]["publisher_trust"]
        self.assertEqual(trust["sequence"], first.sequence + 1)
        args = dict(identity=self.identity, scratch=self.scratch, feed_sha256=trust["digest"])
        dest = self.root / "restored"
        with self.assertRaisesRegex(ValueError, "publisher feed differs"):
            replica.recover(self.remote, self.receipt(old), destination=dest, **args)
        self.assertFalse(dest.exists())
        result = replica.recover(self.remote, self.receipt(name), destination=dest, **args)
        self.assertEqual(result["publisher_trust"], trust)
        self.assertEqual(feeds.manage(dest / "publisher").sequence, first.sequence + 2)
        with self.assertRaisesRegex(ValueError, "rollback"):
            schedule.check_coverage(result, dict(result, publisher_trust=dict(trust, sequence=1)))

    def test_scheduled_cli_and_recovery_without_publisher_or_local_copy(self):
        cmd = [sys.executable, repo.HERE / "backup_schedule.py", self.base, self.local,
               "--records", self.records, "--scratch", self.scratch, "--replica-dir", self.remote,
               "--recipient", self.public]
        result = json.loads(subprocess.check_output(cmd, timeout=60))
        name = result["replica_id"]
        self.assertEqual(name, result["drill"]["id"])
        self.assertFalse(self.alerts())
        self.assertEqual(json.loads(subprocess.check_output(cmd, timeout=60))["status"], "not-due")
        obj = self.remote / (name + ".tar.age")
        self.assertEqual(set(self.remote.iterdir()), {obj, self.remote / replica.MARKER})
        self.assertTrue(obj.read_bytes().startswith(b"age-encryption.org/v1"))
        self.assertNotIn(b"publisher/private", obj.read_bytes())
        self.assertFalse(obj.stat().st_mode & 0o077)
        receipt = self.receipt(name)
        args = [self.remote, "--receipt", receipt]
        self.cli("verify", *args)
        shutil.rmtree(self.local)
        args += ["--identity", self.identity, "--scratch", self.scratch, "--min-channel", "releases/stable=1"]
        self.assertEqual(self.cli("drill", *args)["sha256"], result["backup"]["sha256"])
        destination = self.root / "restored"
        self.cli("restore", *args, destination, "--min-generation", "2", status=1)
        self.assertFalse(destination.exists())
        self.cli("restore", *args, destination)
        self.assertTrue((destination / "publisher/releases/stable").is_symlink())
        self.cli("restore", *args, destination, status=1)
        self.assertFalse(list(self.scratch.iterdir()))

    def test_outage_blocks_pruning_catches_up_and_keeps_remote_receipts(self):
        first = self.run_due()["replica_id"]
        old = self.remote / replica.MARKER
        offline = self.root / "offline"
        old.rename(offline)
        self.now += timedelta(hours=1)
        failed = self.run_due()
        self.assertEqual(failed["phase"], "replication")
        self.assertIn("backup-replication-failed", self.alerts())
        self.assertTrue((self.local / first).exists())
        missed = failed["backup"]["id"]
        self.now += timedelta(hours=1)
        offline.rename(old)
        done = self.run_due()
        self.assertEqual(done["retention"]["removed"], [first, missed])
        self.assertFalse(self.alerts())
        for name in (first, missed, done["replica_id"]):
            self.cli("verify", self.remote, "--receipt", self.receipt(name))

    def test_interrupted_readback_resumes_without_replacing_remote_file(self):
        with patch.object(replica, "checked_copy", side_effect=OSError("mount failed")):
            failed = self.run_due()
        self.assertEqual(failed["phase"], "replication")
        name = failed["backup"]["id"]
        self.cli("verify", self.remote, "--receipt", self.receipt(name), status=1)
        with patch.object(replica, "encrypt", side_effect=AssertionError("unexpected upload")):
            self.assertEqual(self.run_due()["replica_id"], name)
        self.assertFalse(self.alerts())
        self.receipt(name).unlink()
        self.assertIn("backup-record-invalid", self.alerts())

    def test_wrong_identity_and_corrupt_replica_never_restore(self):
        name = self.run_due()["replica_id"]
        wrong = self.root / "other.key"
        self.key(wrong)
        dest = self.root / "restored"
        args = ["restore", self.remote, dest, "--receipt", self.receipt(name), "--scratch", self.scratch]
        error = self.cli(*args, "--identity", wrong, status=1)
        self.assertIn("decryption", error["error"])
        obj = self.remote / (name + ".tar.age")
        with obj.open("r+b") as out:
            out.write(b"BAD")
        error = self.cli(*args, "--identity", self.identity, status=1)
        self.assertIn("fingerprint", error["error"])
        self.assertFalse(dest.exists())
        self.assertFalse(list(self.scratch.iterdir()))

    def test_receipt_from_wrong_publisher_refused_before_restore(self):
        name = self.run_due()["replica_id"]
        path = self.receipt(name)
        saved = backup_state.replica_receipt(path)
        backup_state.save(path, dict(saved, publisher_sha256="0" * 64))
        self.assertIn("backup-record-invalid", self.alerts())
        dest = self.root / "restored"
        error = self.cli("restore", self.remote, dest, "--receipt", path, "--scratch", self.scratch,
                         "--identity", self.identity, status=1)
        self.assertIn("publisher", error["error"])
        self.assertFalse(dest.exists())

    def test_replica_settings_bound_and_destination_isolated(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            self.run_due(replica_dir=self.local)
        name = self.run_due()["replica_id"]
        self.assertEqual(self.run_due(recipient=None, replica_dir=None)["phase"], "replication")
        self.assertEqual(self.run_due(recipient=self.key(self.root / "other.key"))["phase"], "replication")
        (self.remote / replica.MARKER).unlink()
        replica.target(self.remote, initialize=True)
        self.assertEqual(self.run_due()["phase"], "replication")
        self.assertTrue((self.local / name).exists())

    def test_conflict_never_overwrites_or_adopts_existing_blob(self):
        name = backup_state.snapshot_id(self.now)
        path = self.remote / (name + ".tar.age")
        path.write_bytes(b"conflict")
        path.chmod(0o600)
        self.assertEqual(self.run_due()["phase"], "replication")
        self.assertEqual(path.read_bytes(), b"conflict")
        self.assertFalse(self.receipt(name).exists())

    def test_missing_replica_and_damaged_remote_block_local_removal(self):
        name = self.run_due()["replica_id"]
        path = self.remote / (name + ".tar.age")
        offline = self.root / "offline"
        path.rename(offline)
        self.assertEqual(self.run_due()["phase"], "replication")
        offline.rename(path)
        with path.open("r+b") as stream:
            stream.write(b"BAD")
        self.now += timedelta(hours=1)
        result = self.run_due()
        self.assertEqual(result["phase"], "retention")
        self.assertIn("fingerprint mismatch", result["error"])
        self.assertTrue((self.local / name).exists())
        self.assertIn("backup-retention-failed", self.alerts())

    def test_bad_public_key_does_not_bind_schedule(self):
        result = self.run_due(recipient="age1" + "q" * 58)
        self.assertEqual(result["phase"], "replication")
        self.assertFalse(list(self.local.iterdir()))
        self.assertEqual(self.run_due()["status"], "completed")

    def test_enable_replication_between_captures_without_duplicating_backup(self):
        plain = self.run_due(replica_dir=None, recipient=None)
        result = self.run_due()
        self.assertFalse(result["captured"])
        self.assertEqual(result["replica_id"], plain["backup"]["id"])
        self.assertFalse(self.alerts())

    def test_offsite_verification_and_retirement_after_local_pruning(self):
        first = self.run_due()["replica_id"]
        self.now += timedelta(hours=1)
        latest = self.run_due()["replica_id"]
        self.assertFalse((self.local / first).exists())
        opts = dict(keep=1, min_age_hours=0, force=True)
        with patch.object(replica.subprocess, "run", side_effect=AssertionError("unexpected subprocess")):
            plan = maintenance.run(self.remote, self.records, **opts)
            self.assertEqual(plan["candidates"], [first])
            self.assertEqual(plan["verified_count"], 2)
            result = maintenance.run(self.remote, self.records, prune=True, **opts)
            self.assertEqual(result["removed"], [first])
        self.assertFalse(self.alerts())
        self.assertFalse((self.remote / (first + ".tar.age")).exists())
        self.cli("drill", self.remote, "--receipt", self.receipt(latest),
                 "--scratch", self.scratch, "--identity", self.identity)
