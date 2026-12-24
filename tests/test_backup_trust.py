"""Rotate and revoke independent local signing policies using disposable keys."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import backup_receipts as receipts
import backup_state as records
import backup_status as status
import backup_transfer as transfer
import backup_trust as trust


class TransferFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.now = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.publisher = "1" * 64
        self.target = "2" * 32
        self.source, self.reports = root / "records", root / "reports"
        for folder in (self.source, self.reports):
            folder.mkdir(mode=0o700)
        captured = self.now - timedelta(hours=2)
        name = records.snapshot_id(captured)
        stamp = (self.now - timedelta(hours=1)).isoformat()
        summary = dict(id=name, timestamp=captured.isoformat(), sha256="b" * 64, reserved_generation=2)
        config = dict(first=name, latest=name, directory="remote", recipient="age1" + "q" * 58, target=self.target)
        records.save(self.source / records.STATE, dict(schema=1, destination="copies", publisher_sha256=self.publisher,
                     backup=summary, drill=dict(id=name, timestamp=stamp), replication=config))
        saved = dict(id=name, encrypted_sha256="a" * 64, reserved_generation=2)
        records.save(self.source / ("replica-" + name + ".json"), dict(saved, schema=1, publisher_sha256=self.publisher,
                     recipient=config["recipient"], target=self.target, sha256="b" * 64, encrypted_bytes=10, verified=True))
        records.save(self.reports / records.OFFSITE_STATUS, dict(schema=1, publisher_sha256=self.publisher,
                     target=self.target, attempted_at=stamp, interval_hours=168, status="ok", phase="complete",
                     last_success=dict(saved, timestamp=stamp, expired=False)))

    def enroll(self, module):
        self.module = module
        self.channel = module.CHANNEL
        base = self.root / self.channel.name
        base.mkdir()
        self.outbox, self.dest, self.sender, self.receiver, self.old, self.new = [
            base / name for name in ("out", "in", "sender", "receiver", "first", "second")]
        self.output = self.dest / module.PACKET
        for folder in (self.outbox, self.dest):
            folder.mkdir(mode=0o700)
        self.a = transfer.keygen(self.old, module.KEY)["public_key"]
        self.b = transfer.keygen(self.new, module.KEY)["public_key"]
        # Adopt existing single-pin packets in place.
        self.publish(self.old, managed=False)
        self.receive(self.a)
        trust.initialize(self.sender, self.channel, self.outbox, self.a)
        trust.initialize(self.receiver, self.channel, self.dest, self.a)

    def publish(self, keys, managed=True):
        self.now += timedelta(seconds=1)
        source = self.source if self.module is receipts else self.reports
        with patch.object(self.module, "utcnow", return_value=self.now):
            return self.module.publish(source, keys, self.outbox, trust_dir=self.sender if managed else None)

    def receive(self, pin=None):
        with patch.object(self.module, "utcnow", return_value=self.now):
            if self.module is receipts:
                return receipts.receive(self.dest, pin or self.receiver, self.publisher, self.target, inbox=self.outbox)
            return status.receive(self.source, self.dest, pin or self.receiver, inbox=self.outbox)

    def read_current(self):
        if self.module is receipts:
            return receipts.load(self.output, self.receiver, self.now)
        report = dict(publisher_sha256=self.publisher, alerts=[])
        status.health(self.source, self.output, self.now, report, 174, self.receiver, 60)
        self.assertFalse(report["alerts"])
        return report

    def change(self, directory, action, key):
        return trust.update(directory, self.channel, action, key)


class TrustTest(TransferFixture):
    def test_planned_handoff_and_no_switch_back(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.enroll(module)
                for directory in (self.receiver, self.sender):
                    self.change(directory, "stage", self.b)
                self.publish(self.old)
                self.receive()
                self.read_current()
                with self.assertRaisesRegex(ValueError, "not active"):
                    self.publish(self.new)
                self.change(self.sender, "activate", self.b)
                self.publish(self.new)
                self.assertEqual(self.receive()["status"], "received")
                self.assertEqual(trust.show(self.receiver, self.channel)["packet_key"], self.b)
                self.read_current()
                accepted = self.output.read_bytes()
                # Simulate a delayed sender still using the former signing key.
                packet = self.outbox / module.PACKET
                current = packet.read_bytes()
                delayed = self.outbox.parent / "delayed"
                delayed.mkdir(mode=0o700)
                with patch.object(self, "outbox", delayed):
                    self.publish(self.old, managed=False)
                packet.write_bytes((delayed / module.PACKET).read_bytes())
                with self.assertRaisesRegex(ValueError, "switch back"):
                    self.receive()
                policy = self.change(self.receiver, "activate", self.b)
                self.assertEqual(policy["retired"], [self.a])
                self.assertEqual(policy["revision"], 3)
                with self.assertRaisesRegex(ValueError, "no trusted"):
                    self.receive()
                self.assertEqual(self.output.read_bytes(), accepted)
                packet.write_bytes(current)
                with self.assertRaisesRegex(ValueError, "not active"):
                    self.publish(self.old)
                self.publish(self.new)
                self.receive()
                self.read_current()
                self.change(self.receiver, "revoke", self.a)
                with self.assertRaisesRegex(ValueError, "reuse"):
                    self.change(self.receiver, "stage", self.a)

    def test_emergency_revocation_blocks_live_use_then_recovers(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.enroll(module)
                before = self.output.read_bytes()
                for folder in (self.receiver, self.sender):
                    self.change(folder, "revoke", self.a)
                    with self.assertRaisesRegex(ValueError, "reuse"):
                        self.change(folder, "stage", self.a)
                    self.change(folder, "stage", self.b)
                with self.assertRaises(ValueError):
                    self.read_current()
                self.assertEqual(trust.show(self.receiver, self.channel)["packet_status"], "unverified")
                with self.assertRaises(ValueError):
                    self.receive()
                with self.assertRaises(ValueError):
                    self.publish(self.old)
                with self.assertRaisesRegex(ValueError, "enrolled"):
                    self.publish(self.old, managed=False)
                with self.assertRaisesRegex(ValueError, "enrolled"):
                    self.receive(self.a)
                self.assertEqual(self.output.read_bytes(), before)
                for folder in (self.sender, self.receiver):
                    self.change(folder, "activate", self.b)
                with self.assertRaises(ValueError):
                    self.read_current()
                self.publish(self.new)
                self.receive()
                self.read_current()
                self.assertNotEqual(self.output.read_bytes(), before)

    def test_checkpoint_must_match_exact_local_packet(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.enroll(module)
                first = self.output.read_bytes()
                self.publish(self.old)
                self.receive()
                for directory in (self.receiver, self.sender):
                    self.change(directory, "stage", self.b)
                    self.change(directory, "activate", self.b)
                self.publish(self.new)
                self.output.write_bytes(first)
                with self.assertRaisesRegex(ValueError, "no trusted"):
                    self.receive()
                self.output.unlink()
                with self.assertRaisesRegex(ValueError, "missing transfer ordering"):
                    self.receive()

    def test_checkpoint_expires_after_replacement(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.enroll(module)
                checkpoint = self.output.read_bytes()
                for directory in (self.receiver, self.sender):
                    self.change(directory, "stage", self.b)
                    self.change(directory, "activate", self.b)
                self.publish(self.new)
                self.receive()
                self.output.write_bytes(checkpoint)
                with self.assertRaisesRegex(ValueError, "no trusted"):
                    self.receive()
                self.output.unlink()
                with self.assertRaisesRegex(ValueError, "missing transfer ordering"):
                    self.receive()
                self.change(self.receiver, "revoke", self.b)

    def test_prior_ordering_rules_survive_rotation(self):
        self.enroll(status)
        for folder in (self.sender, self.receiver):
            self.change(folder, "stage", self.b)
            self.change(folder, "activate", self.b)
        path = self.reports / records.OFFSITE_STATUS
        job = records.read(path)
        job["attempted_at"] = (self.now - timedelta(days=1)).isoformat()
        records.save(path, job)
        with self.assertRaisesRegex(ValueError, "older drill"):
            self.publish(self.new)
        self.enroll(receipts)
        self.change(self.sender, "stage", self.b)
        self.change(self.sender, "activate", self.b)
        ledger = next(self.source.glob("replica-snapshot-*.json"))
        records.save(ledger, records.read(ledger) | dict(encrypted_sha256="d" * 64))
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            self.publish(self.new)

    def test_channel_and_endpoint_isolation_and_bad_state(self):
        self.enroll(status)
        with self.assertRaises(ValueError):
            trust.load(self.receiver, trust.RECEIPTS)
        with self.assertRaises(ValueError):
            self.receive(self.sender)
        with self.assertRaisesRegex(ValueError, "enrolled"):
            trust.initialize(self.receiver, self.channel, self.dest, self.a)
        with self.assertRaises(ValueError):
            self.change(self.receiver, "activate", self.b)
        self.change(self.receiver, "stage", self.b)
        self.change(self.receiver, "revoke", self.b)
        self.read_current()
        with self.assertRaises(ValueError):
            self.change(self.receiver, "stage", self.b)
        path = self.receiver / trust.POLICY
        self.assertFalse(path.stat().st_mode & 0o077)
        records.save(path, records.read(path) | dict(revoked=[self.a]))
        with self.assertRaises(ValueError):
            self.read_current()

    def test_revocation_survives_corrupt_packet(self):
        self.enroll(receipts)
        self.output.write_bytes(b"invalid")
        self.change(self.receiver, "revoke", self.a)
        self.assertEqual(trust.load(self.receiver, self.channel)["revoked"], [self.a])
        with self.assertRaises(ValueError):
            self.receive()

    def test_concurrent_changes_and_missing_enrollment(self):
        self.enroll(receipts)
        with transfer.locked(self.dest):
            with self.assertRaises(BlockingIOError):
                self.change(self.receiver, "revoke", self.a)
        self.assertEqual(trust.show(self.receiver, self.channel)["active"], self.a)
        trust.marker(self.dest, self.channel).unlink()
        with self.assertRaisesRegex(ValueError, "enrollment"):
            self.receive()
        with self.assertRaisesRegex(ValueError, "enrollment"):
            self.read_current()

    def test_management_and_transfer_cli(self):
        def cli(module, *args):
            proc = subprocess.run([sys.executable, module.__file__, *args],
                                  capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return json.loads(proc.stdout)

        for module in (status, receipts):
            name = module.CHANNEL.name
            base = self.root / name
            base.mkdir()
            keys, next_keys, outbox, dest, sender, receiver = [
                base / p for p in ("key1", "key2", "out", "received", "signing", "verifying")]
            outbox.mkdir(mode=0o700)
            dest.mkdir(mode=0o700)
            first = cli(module, "keygen", keys)["public_key"]
            second = cli(module, "keygen", next_keys)["public_key"]
            for directory, endpoint in ((sender, outbox), (receiver, dest)):
                cli(trust, "init", name, directory, "--packet-dir", endpoint, "--public-key", first)
                cli(trust, "stage", name, directory, "--public-key", second)
                cli(trust, "activate", name, directory, "--public-key", second)
                cli(trust, "revoke", name, directory, "--public-key", first)
                policy = cli(trust, "show", name, directory)
                self.assertEqual(policy["revoked"], [first])
                self.assertEqual(policy["packet_status"], "missing")
            source = ["--status-dir", self.reports] if module is status else ["--records", self.source]
            pins = (["--records", self.source] if module is status
                    else ["--publisher-sha256", self.publisher, "--target", self.target])
            cli(module, "publish", *source, "--key-dir", next_keys, "--outbox", outbox, "--trust-dir", sender)
            result = cli(module, "receive", *pins, "--inbox", outbox, "--destination", dest, "--trust-dir", receiver)
            self.assertEqual(result["status"], "received")
            self.assertEqual(cli(trust, "show", name, receiver)["packet_key"], second)
