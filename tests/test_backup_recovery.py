"""Exercise offline pin changes without sharing private keys between hosts."""
from datetime import timedelta
import json
import shutil
import subprocess
import sys
from unittest.mock import patch

import backup_authority as authority
import backup_distribution as feed
import backup_receipts as receipts
import backup_recovery as recovery
import backup_state as records
import backup_status as status
import backup_transfer as transfer
import backup_trust as trust
from tests.test_backup_authority import AuthorityFixture


class RecoveryFixture(AuthorityFixture):
    def start(self, module):
        self.prepare(module)
        root = self.outbox.parent
        self.new_offline = root / "replacement"
        self.replacement = transfer.keygen(self.new_offline, recovery.KEY)["public_key"]
        self.request, self.change = root / "request.json", root / "change.json"

    def propose(self, emergency=False):
        recovery.request(self.channel, self.new_offline, self.stream, self.pin, self.recovery,
                         self.request, emergency=emergency)

    def sign_change(self):
        recovery.endorse(self.channel, self.offline, self.stream, self.pin, self.replacement,
                         self.request, self.change)

    def apply(self, directory, *, emergency=False):
        return recovery.update(directory, self.channel, self.pin, self.replacement,
                               change=self.request if emergency else self.change)

    def rotate_authority(self, changes=()):
        self.approve(recovery_changes=changes)
        current = authority.install(self.inbox, self.channel, self.next, self.recovery, self.approval,
                                    recovery_changes=changes)
        for folder in (self.receiver, self.sender):
            self.sync(folder)
        self.authority, self.pin, self.digest = self.next, self.successor, current["digest"]
        self.next = self.next.with_name(self.next.name + "-next")
        self.successor = transfer.keygen(self.next, feed.KEY)["public_key"]
        self.approval = self.next.with_suffix(".approval")


class RecoveryKeyTest(RecoveryFixture):
    def test_planned_rotation_between_two_online_handoffs(self):
        for module in (receipts, status):
            with self.subTest(channel=module.CHANNEL.name):
                self.start(module)
                self.rotate_authority()
                self.propose()
                self.sign_change()
                before = self.output.read_bytes()
                for directory in (self.receiver, self.sender):
                    self.assertEqual(self.apply(directory)["status"], "rotated")
                    policy = trust.show(directory, self.channel)
                    self.assertEqual(policy["recovery_key"], self.replacement)
                    self.assertEqual(policy["recovery_retired"], [self.recovery])
                    with self.assertRaises(ValueError):
                        self.apply(directory)
                self.issue("renew")
                self.digest = trust.fingerprint(records.read(self.path))
                for folder in (self.receiver, self.sender):
                    self.sync(folder)
                self.assertEqual(self.output.read_bytes(), before)
                self.read_current()
                self.offline, self.recovery = self.new_offline, self.replacement
                with self.assertRaisesRegex(ValueError, "supply the recovery changes"):
                    self.approve()
                self.rotate_authority([self.change])
                self.publish(self.old)
                self.receive()
                self.read_current()

    def test_emergency_replacement_without_old_private_key(self):
        for module in (receipts, status):
            with self.subTest(channel=module.CHANNEL.name):
                self.start(module)
                self.rotate_authority()
                shutil.rmtree(self.offline)
                self.propose(emergency=True)
                for directory in (self.receiver, self.sender):
                    with self.assertRaisesRegex(ValueError, "revoke"):
                        self.apply(directory, emergency=True)
                    recovery.update(directory, self.channel, self.pin, self.recovery)
                    with self.assertRaisesRegex(ValueError, "replace the revoked"):
                        authority.configure(directory, self.channel, self.pin, recovery=self.recovery)
                    self.assertEqual(self.apply(directory, emergency=True)["status"], "replaced")
                    self.assertEqual(trust.show(directory, self.channel)["recovery_revoked"], [self.recovery])
                self.offline, self.recovery = self.new_offline, self.replacement
                self.rotate_authority([self.request])
                self.read_current()

    def test_revocation_blocks_pending_approval_but_preserves_normal_transfers(self):
        self.start(status)
        self.approve()
        recovery.update(self.receiver, self.channel, self.pin, self.recovery)
        self.publish(self.old)
        self.receive()
        self.read_current()
        self.install()
        with self.assertRaisesRegex(ValueError, "missing recovery pin"):
            self.sync(self.receiver)
        self.propose()
        self.sign_change()
        with self.assertRaisesRegex(ValueError, "wrong current"):
            self.apply(self.receiver)

        policy = trust.load(self.receiver, self.channel)
        self.assertNotIn("recovery_key", policy)
        self.assertEqual(policy["recovery_pending"], self.recovery)

    def test_multiple_archived_changes_are_ordered_and_bound_to_the_new_authority(self):
        self.start(status)
        self.rotate_authority()
        withdrawn = self.recovery
        changes = []
        # Both changes were applied while fresh, before yesterday's requests expired.
        with patch.object(recovery, "utcnow", return_value=feed.utcnow() - timedelta(days=2)):
            for i in range(2):
                self.propose()
                self.sign_change()
                for folder in (self.receiver, self.sender):
                    self.apply(folder)
                changes.append(self.change)
                self.offline, self.recovery = self.new_offline, self.replacement
                if not i:
                    self.new_offline = self.root / "third"
                    self.replacement = transfer.keygen(self.new_offline, recovery.KEY)["public_key"]
                    self.request, self.change = self.root / "request2", self.root / "change2"
        for invalid in (changes[::-1], changes[:1], changes[1:], changes + changes):
            with self.assertRaises(ValueError):
                self.approve(recovery_changes=invalid)
        with patch.object(self, "successor", withdrawn), self.assertRaisesRegex(ValueError, "reuse"):
            self.approve(recovery_changes=changes)
        self.rotate_authority(changes)
        self.read_current()

    def test_retired_root_cannot_sign_a_new_handoff(self):
        self.start(receipts)
        self.propose()
        self.sign_change()
        self.apply(self.receiver)
        self.approve()
        self.install()
        before = (self.receiver / trust.POLICY).read_bytes()
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.sync(self.receiver)
        self.assertEqual(before, (self.receiver / trust.POLICY).read_bytes())

    def test_retired_key_cannot_authorize_or_return_in_a_different_role(self):
        self.start(receipts)
        self.propose()
        self.sign_change()
        self.apply(self.receiver)
        recovery.update(self.receiver, self.channel, self.pin, self.recovery)
        policy = trust.show(self.receiver, self.channel)
        self.assertEqual(policy["recovery_retired"], [])
        self.assertEqual(policy["recovery_revoked"], [self.recovery])
        self.issue("stage", self.recovery)
        with self.assertRaisesRegex(ValueError, "separate"):
            self.sync(self.receiver)
        self.digest = trust.fingerprint(records.read(self.path))
        # A previous pin cannot be selected again, even with two signatures.
        self.request.unlink()
        self.change.unlink()
        recovery.request(self.channel, self.offline, self.stream, self.pin, self.replacement, self.request)
        recovery.endorse(self.channel, self.new_offline, self.stream, self.pin, self.recovery, self.request, self.change)
        with self.assertRaisesRegex(ValueError, "reuse"):
            recovery.update(self.receiver, self.channel, self.pin, self.recovery, change=self.change)

    def test_wrong_scope_pin_signature_or_expiry_preserves_state(self):
        self.start(receipts)
        initial = (self.receiver / trust.POLICY).read_bytes()
        self.propose()
        with self.assertRaises(ValueError):
            self.apply(self.receiver, emergency=True)
        for channel, stream, online, new in ((trust.STATUS, self.stream, self.pin, self.replacement),
                                             (self.channel, "0" * 64, self.pin, self.replacement),
                                             (self.channel, self.stream, self.successor, self.replacement),
                                             (self.channel, self.stream, self.pin, self.b)):
            with self.assertRaises(ValueError):
                recovery.endorse(channel, self.offline, stream, online, new, self.request, self.change)
        self.sign_change()
        with self.assertRaisesRegex(ValueError, "independent pin"):
            recovery.update(self.receiver, self.channel, self.pin, self.b, change=self.change)
        with patch.object(recovery, "utcnow", return_value=feed.utcnow() + timedelta(days=1)):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.apply(self.receiver)
        with patch.object(recovery, "utcnow", return_value=feed.utcnow() - timedelta(minutes=1)):
            with self.assertRaisesRegex(ValueError, "future"):
                self.apply(self.receiver)
        data = records.read(self.change)
        records.save(self.change, data | dict(signature="0" * 128))
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.apply(self.receiver)
        data["request"]["mode"] = "replace"
        records.save(self.change, data)
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.apply(self.receiver)
        self.assertEqual((self.receiver / trust.POLICY).read_bytes(), initial)

    def test_revocation_serializes_with_endpoint_and_preserves_authority_block(self):
        self.start(status)
        with transfer.locked(self.dest), self.assertRaises(BlockingIOError):
            recovery.update(self.receiver, self.channel, self.pin, self.recovery)
        authority.configure(self.receiver, self.channel, self.pin)
        recovery.update(self.receiver, self.channel, self.pin, self.recovery)
        self.propose(emergency=True)
        self.apply(self.receiver, emergency=True)
        with self.assertRaisesRegex(ValueError, "blocked"):
            self.sync(self.receiver)
        with self.assertRaisesRegex(ValueError, "not current"):
            self.read_current()

    def test_cli_separate_offline_steps_and_local_revocation(self):
        self.start(status)

        def cli(action, *args):
            result = subprocess.check_output([sys.executable, recovery.__file__, action, "status",
                                              "--authority-key", self.pin, *args], timeout=15)
            self.assertNotIn(str(self.root).encode(), result)
            return json.loads(result)

        cli("request", "--stream", self.stream, "--key-dir", self.new_offline, "--recovery-key", self.recovery,
            "--output", self.request)
        cli("endorse", "--stream", self.stream, "--key-dir", self.offline, "--next-key", self.replacement,
            "--request", self.request, "--output", self.change)
        self.assertEqual(cli("apply", self.receiver, "--next-key", self.replacement,
                             "--change", self.change)["status"], "rotated")
        self.assertEqual(cli("revoke", self.receiver, "--recovery-key", self.replacement)["status"], "revoked")
        for path in (self.request, self.change):
            self.assertFalse(path.stat().st_mode & 0o077)
            self.assertNotIn(b"PRIVATE KEY", path.read_bytes())
