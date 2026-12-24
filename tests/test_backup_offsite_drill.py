"""Rehearse recovery from copied receipts and replicas without a live publisher."""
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

import backup_offsite_drill as drill
import backup_receipts as receipts
import backup_replica
import backup_schedule
import backup_state as records
import backup_status as transfer
import backup_transfer
import backup_trust as trust
import release
import repo


class DrillGuardTest(unittest.TestCase):
    def test_invalid_health_options(self):
        for option, args in (
                ("--backup-records", ["health", "--offsite-drill-status", "status"]),
                ("--offsite-drill-status", ["health", "--backup-records", "records", "--max-offsite-drill-age-hours", "2"]),
                ("--monitor", ["renew-due", "--backup-records", "records", "--offsite-drill-status", "status"])):
            proc = subprocess.run([sys.executable, repo.HERE / "release.py", "--base", "missing", *args],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(option, proc.stderr.split("error:")[-1])

    def test_overlapping_paths_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, "separate"):
                drill.run(root / "remote", root / "records", root / "remote", root / "key", root / "scratch")
            with self.assertRaisesRegex(ValueError, "identity"):
                drill.run(root / "remote", root / "records", root / "status",
                          root / "records/key", root / "scratch")


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "install age for off-site drill tests")
class OffsiteDrillTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = cls.fixture = Path(tmp.name)
        base = root / "publisher"
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)])
        release.release(base, base / "releases", "stage")
        release.release(base, base / "releases", "promote", 1, "stable")
        for name in ("copies", "receipts", "target", "scratch"):
            (root / name).mkdir(mode=0o700)
        cls.key = root / "recovery.key"
        cls.wrong = root / "other.key"
        for path in (cls.key, cls.wrong):
            subprocess.run(["age-keygen", "-o", path], check=True, capture_output=True)
        recipient = subprocess.check_output(["age-keygen", "-y", cls.key], text=True).strip()
        backup_replica.target(root / "target", initialize=True)
        cls.start = datetime.now(timezone.utc) - timedelta(hours=6)
        with patch.object(backup_schedule, "utcnow", return_value=cls.start):
            result = backup_schedule.run(base, root / "copies", root / "receipts", root / "scratch",
                                         replica_dir=root / "target", recipient=recipient)
        cls.name = result["replica_id"]
        shutil.rmtree(root / "copies")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.now = self.start + timedelta(hours=1)
        self.base = shutil.copytree(self.fixture / "publisher", root / "publisher", symlinks=True)
        self.remote = shutil.copytree(self.fixture / "target", root / "mounted")
        self.trusted, self.status, self.scratch = [root / name for name in ("trusted", "reports", "scratch")]
        for path in (self.trusted, self.status, self.scratch):
            path.mkdir(mode=0o700)
        self.path = self.status / records.OFFSITE_STATUS
        self.ledger = self.trusted / ("replica-" + self.name + ".json")
        for path in (self.ledger, self.trusted / records.STATE):
            shutil.copy2(self.fixture / "receipts" / path.name, path)
        self.command = [str(Path(drill.__file__)), str(self.remote), "--records", str(self.trusted),
                        "--status-dir", str(self.status), "--identity", str(self.key), "--scratch", str(self.scratch)]

    def run_due(self, *, key=None, **options):
        with patch.object(drill, "utcnow", return_value=self.now):
            return drill.run(self.remote, self.trusted, self.status, key or self.key, self.scratch, **options)

    def health(self, *options, monitor=False, status=0):
        action = ["renew-due", "--monitor"] if monitor else ["health"]
        proc = subprocess.run([sys.executable, repo.HERE / "release.py", "--base", self.base, *action,
                               "--backup-records", self.fixture / "receipts", "--offsite-drill-status", self.path,
                               *options], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, status, proc.stdout + proc.stderr)
        self.events = [json.loads(line) for line in proc.stderr.splitlines()]
        report = json.loads(proc.stdout)
        if monitor:
            report = report["monitor"]
        self.alerts = {a["code"] for a in report["alerts"]}
        return report

    def test_cli_persists_and_reads_only_copied_records(self):
        self.health(status=1)
        self.assertEqual(self.alerts, {"offsite-drill-missing"})
        self.assertFalse(self.path.exists())
        before = {p: p.read_bytes() for folder in (self.trusted, self.remote) for p in folder.iterdir()}
        cmd = [sys.executable, *self.command, "--min-channel", "releases/stable=1"]
        result = json.loads(subprocess.check_output(cmd, timeout=60))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["last_success"]["id"], self.name)
        self.assertEqual(json.loads(subprocess.check_output(cmd, timeout=60))["status"], "not-due")
        self.assertEqual(before, {p: p.read_bytes() for folder in (self.trusted, self.remote) for p in folder.iterdir()})
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertFalse(self.path.stat().st_mode & 0o077)
        self.assertEqual(self.health()["offsite_drill"]["id"], self.name)
        self.assertFalse(self.alerts)

    def test_failure_preserves_success_retry_resolves_once_and_redacts(self):
        first = self.run_due()
        self.now += timedelta(hours=1)
        failed = self.run_due(key=self.wrong, force=True)
        self.assertEqual(failed["status"], "error")
        self.assertEqual(failed["last_success"], first["last_success"])
        self.assertEqual(failed["phase"], "restore")
        self.assertFalse(list(self.scratch.iterdir()))
        self.health(monitor=True, status=1)
        self.assertEqual(self.alerts, {"offsite-drill-failed"})
        self.assertEqual(self.events[0]["transition"], "opened")
        with patch.object(backup_replica, "recover", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.run_due()
        self.health(monitor=True, status=1)
        self.assertFalse(self.events)
        for data in (self.path.read_text(), (self.base / "releases/.monitor/events.jsonl").read_text()):
            self.assertNotIn(str(self.wrong), data)
            self.assertNotIn(str(self.remote), data)
            self.assertNotIn("AGE-SECRET-KEY", data)
        self.assertEqual(self.run_due()["status"], "completed")
        self.health(monitor=True)
        self.assertEqual(self.events[0]["transition"], "resolved")

    def test_signed_delivery_to_health_and_monitored_worker(self):
        outbox, received, keys = [self.root / name for name in ("outbox", "received", "signer")]
        for path in outbox, received:
            path.mkdir(mode=0o700)
        pin = transfer.keygen(keys)["public_key"]
        self.path = received / transfer.PACKET
        flags = ["--offsite-drill-key", pin]

        def send():
            transfer.publish(self.status, keys, outbox)
            transfer.receive(self.fixture / "receipts", received, pin, inbox=outbox)

        self.health(*flags, status=1)
        self.assertEqual(self.alerts, {"offsite-status-missing"})
        self.run_due()
        send()
        report = self.health(*flags)
        self.assertEqual(report["offsite_drill"]["id"], self.name)
        self.assertIn("offsite_status_age_seconds", report)
        self.health("--offsite-drill-key", "0" * 64, status=1)
        self.assertEqual(self.alerts, {"offsite-status-invalid"})
        self.now += timedelta(hours=1)
        self.run_due(key=self.wrong, force=True)
        send()
        self.health(*flags, monitor=True, status=1)
        self.assertEqual(self.events[0]["transition"], "opened")
        self.assertEqual(self.alerts, {"offsite-drill-failed"})
        self.now += timedelta(hours=1)
        self.run_due()
        send()
        self.health(*flags, monitor=True)
        self.assertEqual(self.events[0]["transition"], "resolved")
        records.save(self.path, records.offsite_status(self.status / records.OFFSITE_STATUS))
        self.health(*flags, status=1)
        self.assertEqual(self.alerts, {"offsite-status-invalid"})

    def test_signed_inventory_only_drill_and_manual_restore(self):
        keys, exchange, accepted = [self.root / name for name in ("keys", "exchange", "accepted")]
        for path in (exchange, accepted):
            path.mkdir(mode=0o700)
        public = backup_transfer.keygen(keys, receipts.KEY)["public_key"]
        saved = records.replica_receipt(self.ledger)
        receipts.publish(self.trusted, keys, exchange)
        receipts.receive(accepted, public, saved["publisher_sha256"], saved["target"], inbox=exchange)
        self.assertEqual(list(accepted.iterdir()), [accepted / receipts.PACKET])
        self.trusted = accepted
        self.now = datetime.now(timezone.utc)
        first = self.run_due(receipt_key=public)
        self.assertEqual(first["status"], "completed", first)
        self.assertEqual(first["last_success"]["id"], self.name)
        restored = self.root / "restored"
        cmd = [sys.executable, backup_replica.__file__, "restore", self.remote, restored,
               "--receipt", accepted / receipts.PACKET, "--receipt-key", public, "--snapshot-id", self.name,
               "--identity", self.key, "--scratch", self.scratch, "--min-channel", "releases/stable=1"]
        self.assertEqual(json.loads(subprocess.check_output(cmd, timeout=60))["sha256"], saved["sha256"])
        self.assertTrue((restored / "publisher/releases/stable").is_symlink())
        self.now += timedelta(hours=2)
        with patch.object(backup_replica, "recover", side_effect=AssertionError("unexpected decryption")):
            failed = self.run_due(receipt_key=public, force=True)
            self.assertEqual(failed["phase"], "selection")
            self.assertEqual(failed["last_success"], first["last_success"])
            self.assertEqual(self.run_due(receipt_key="0" * 64)["phase"], "selection")
            for plain in (self.ledger, self.ledger.parent / records.STATE):
                shutil.copy2(plain, accepted / plain.name)
            self.assertEqual(self.run_due()["phase"], "selection")

    def test_revocation_blocks_drill_restore_and_monitored_status(self):
        signing, outbox, received, policy = [self.root / p for p in ("signing", "out", "accepted", "policy")]
        outbox.mkdir(mode=0o700)
        received.mkdir(mode=0o700)
        pin = backup_transfer.keygen(signing, receipts.KEY)["public_key"]
        item = records.replica_receipt(self.ledger)
        receipts.publish(self.trusted, signing, outbox)
        receipts.receive(received, pin, item["publisher_sha256"], item["target"], inbox=outbox)
        trust.initialize(policy, trust.RECEIPTS, received, pin)
        cmd = [*self.command, "--receipt-trust-dir", str(policy)]
        cmd[cmd.index(str(self.trusted))] = str(received)
        first = json.loads(subprocess.check_output([sys.executable, *cmd], timeout=60))
        self.assertEqual(first["status"], "completed")
        self.trusted = received
        self.now = datetime.now(timezone.utc)
        self.assertEqual(self.run_due(receipt_key=policy)["status"], "not-due")
        trust.update(policy, trust.RECEIPTS, "revoke", pin)
        with patch.object(backup_replica, "recover", side_effect=AssertionError("unexpected decryption")):
            self.assertEqual(self.run_due(receipt_key=policy)["phase"], "selection")
        dest = self.root / "no-restore"
        restore = [sys.executable, backup_replica.__file__, "restore", self.remote, dest,
                   "--receipt", received / receipts.PACKET, "--receipt-trust-dir", policy,
                   "--identity", self.key, "--scratch", self.scratch]
        failed = subprocess.run(restore, capture_output=True, text=True, timeout=60)
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertIn("no trusted", failed.stdout)
        self.assertFalse(dest.exists())

        keys = self.root / "report-keys"
        status_pin = transfer.keygen(keys)["public_key"]
        transfer.publish(self.status, keys, outbox)
        transfer.receive(self.fixture / "receipts", received, status_pin, inbox=outbox)
        status_policy = self.root / "status-policy"
        trust.initialize(status_policy, trust.STATUS, received, status_pin)
        self.path = received / transfer.PACKET
        flags = ["--offsite-drill-trust-dir", status_policy]
        self.health(*flags, monitor=True, status=1)
        self.assertEqual(self.alerts, {"offsite-drill-failed"})
        trust.update(status_policy, trust.STATUS, "revoke", status_pin)
        self.health(*flags, monitor=True, status=1)
        self.assertEqual(self.alerts, {"offsite-status-invalid"})
        self.health("--offsite-drill-key", status_pin, status=1)
        self.assertEqual(self.alerts, {"offsite-status-invalid"})

        # Replace both keys in place and confirm an actual drill clears the alerts.
        new_receipts, new_status = self.root / "next-receipts", self.root / "next-status"
        for channel, first, receiver, new_keys, filename in (
                (trust.RECEIPTS, pin, policy, new_receipts, receipts.KEY),
                (trust.STATUS, status_pin, status_policy, new_status, transfer.KEY)):
            sender = self.root / ("sender-" + channel.name)
            trust.initialize(sender, channel, outbox, first)
            trust.update(sender, channel, "revoke", first)
            successor = backup_transfer.keygen(new_keys, filename)["public_key"]
            for directory in (receiver, sender):
                trust.update(directory, channel, "stage", successor)
                trust.update(directory, channel, "activate", successor)
        receipts.publish(self.fixture / "receipts", new_receipts, outbox, trust_dir=self.root / "sender-receipts")
        receipts.receive(received, policy, item["publisher_sha256"], item["target"], inbox=outbox)
        self.now = datetime.now(timezone.utc)
        self.assertEqual(self.run_due(receipt_key=policy)["status"], "completed")
        transfer.publish(self.status, new_status, outbox, trust_dir=self.root / "sender-status")
        transfer.receive(self.fixture / "receipts", received, status_policy, inbox=outbox)
        self.health(*flags, monitor=True)
        self.assertFalse(self.alerts)
        self.assertTrue(any(event["transition"] == "resolved" for event in self.events))

    def test_interruption_and_concurrent_job(self):
        with patch.object(backup_replica, "recover", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.run_due()
        self.assertEqual(records.read(self.path)["status"], "running")
        self.health()
        self.assertEqual(self.alerts, {"offsite-drill-pending"})
        job = records.read(self.path)
        job["attempted_at"] = (self.now - timedelta(hours=2)).isoformat()
        records.save(self.path, job)
        self.health(status=1)
        self.assertEqual(self.alerts, {"offsite-drill-stalled"})
        self.now += timedelta(hours=1)
        self.assertEqual(self.run_due()["status"], "completed")
        fd = os.open(self.status, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.run_due(force=True)
        finally:
            os.close(fd)

    def test_corruption_stale_replica_and_wrong_channel_floor(self):
        self.assertEqual(self.run_due(channel_floors=["releases/stable=2"])["status"], "error")
        self.assertEqual(self.run_due(minimum_generation=2)["status"], "error")
        self.now += timedelta(hours=1)
        self.assertEqual(self.run_due(max_replica_hours=1)["phase"], "selection")
        with (self.remote / (self.name + ".tar.age")).open("r+b") as stream:
            stream.write(b"BAD")
        self.assertEqual(self.run_due()["phase"], "restore")
        self.assertIsNone(records.read(self.path).get("last_success"))
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_missing_or_mismatched_receipts_and_target_refused_before_decryption(self):
        saved = records.read(self.ledger)
        with patch.object(backup_replica, "recover", side_effect=AssertionError("unexpected restore")):
            for change in (dict(verified=False), dict(publisher_sha256="0" * 64), dict(target="0" * 32),
                           dict(sha256="0" * 64), dict(reserved_generation=2)):
                records.save(self.ledger, saved | change)
                self.assertEqual(self.run_due()["phase"], "selection")
            self.ledger.unlink()
            self.assertEqual(self.run_due()["phase"], "selection")
            records.save(self.ledger, saved)
            (self.remote / backup_replica.MARKER).unlink()
            self.assertEqual(self.run_due()["phase"], "selection")

    def test_stale_future_and_mismatched_health(self):
        self.run_due()
        self.health("--max-offsite-drill-age-hours", "1", status=1)
        self.assertEqual(self.alerts, {"offsite-drill-stale"})
        job = records.read(self.path)
        records.save(self.path, job | dict(target="0" * 32))
        self.health(status=1)
        self.assertEqual(self.alerts, {"offsite-drill-record-invalid"})
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        job["last_success"]["timestamp"] = future
        records.save(self.path, job | dict(attempted_at=future))
        self.health(status=1)
        self.assertEqual(self.alerts, {"offsite-drill-clock-ahead"})

    def test_previous_success_prevents_rollback_and_changed_ciphertext(self):
        success = self.run_due()["last_success"]
        job = records.read(self.path)
        for change in (dict(id=records.snapshot_id(self.now - timedelta(minutes=1))),
                       dict(reserved_generation=2), dict(encrypted_sha256="0" * 64)):
            records.save(self.path, job | dict(last_success=success | change))
            with patch.object(backup_replica, "recover", side_effect=AssertionError("unexpected restore")):
                result = self.run_due(force=True)
            self.assertEqual(result["phase"], "selection")
            self.assertEqual(result["last_success"], success | change)

    def test_expired_metadata_warning_and_strict_drill(self):
        original = backup_replica.recover

        def expired(*args, **kwargs):
            if kwargs["require_fresh"]:
                raise ValueError("metadata expired")
            return original(*args, **kwargs) | dict(expired=["working"])

        with patch.object(backup_replica, "recover", side_effect=expired):
            self.assertEqual(self.run_due()["status"], "completed")
            self.health()
            self.assertEqual(self.alerts, {"offsite-drill-metadata-expired"})
            self.assertEqual(self.run_due(force=True, require_fresh=True)["status"], "error")
        self.health(status=1)
        self.assertIn("offsite-drill-failed", self.alerts)

    def test_restored_history_must_match_receipt(self):
        item = records.read(self.ledger)
        item["coverage"]["stores"] = {}
        records.save(self.ledger, item)
        self.assertEqual(self.run_due()["phase"], "validation")
        self.assertFalse(list(self.scratch.iterdir()))

    def test_foreground_checks_schedule(self):
        output = io.StringIO()

        def advance(seconds):
            self.now += timedelta(seconds=seconds)
            if len(output.getvalue().splitlines()) == 3:
                raise KeyboardInterrupt

        argv = [*self.command, "--every-minutes", "60", "--interval-hours", "2"]
        with patch.object(sys, "argv", argv), patch.object(drill, "utcnow", lambda: self.now), \
                patch.object(drill.time, "sleep", advance), redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            drill.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()],
                         ["completed", "not-due", "completed"])
