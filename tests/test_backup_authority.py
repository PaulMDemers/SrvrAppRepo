"""Exercise online authority replacement with disposable, independently held keys."""
from datetime import timedelta
import json
import shutil
import subprocess
import sys
from unittest.mock import patch

import backup_authority as authority
import backup_distribution as feed
import backup_receipts as receipts
import backup_state as records
import backup_status as status
import backup_transfer as transfer
import backup_trust as trust
from tests.test_backup_distribution import DistributionFixture


class AuthorityFixture(DistributionFixture):
    def prepare(self, module, *, pin=True):
        self.setup_stream(module)
        base = self.outbox.parent
        self.offline, self.next, self.approval = [base / p for p in ("offline", "next", "approval.json")]
        self.recovery = transfer.keygen(self.offline, authority.KEY)["public_key"]
        self.successor = transfer.keygen(self.next, feed.KEY)["public_key"]
        self.digest = trust.fingerprint(records.read(self.path))
        if pin:
            for directory in (self.sender, self.receiver):
                authority.configure(directory, self.channel, self.pin, recovery=self.recovery)

    def approve(self, **options):
        return authority.approve(self.inbox, self.channel, self.offline, self.pin, self.successor,
                                 self.stream, self.digest, self.approval, **options)

    def install(self):
        return authority.install(self.inbox, self.channel, self.next, self.recovery, self.approval)


class AuthorityTest(AuthorityFixture):
    def test_planned_rotation_survives_renewal_with_unchanged_transfer_keys(self):
        for module in (receipts, status):
            with self.subTest(module=module.__name__):
                self.prepare(module)
                before = self.output.read_bytes()
                old = self.path.read_bytes()
                self.approve()
                self.assertEqual(self.install()["revision"], 2)
                with self.assertRaises(ValueError):
                    self.issue("renew")
                feed.publish(self.inbox, self.channel, self.next, "renew")
                for folder in (self.receiver, self.sender):
                    self.assertEqual(self.sync(folder)["authority"], self.successor)
                    self.assertEqual(self.sync(folder)["status"], "unchanged")
                    self.assertEqual(trust.show(folder, self.channel)["distribution"]["former"], [self.pin])
                self.assertEqual(before, self.output.read_bytes())
                self.read_current()
                self.publish(self.old)
                self.receive()
                self.path.write_bytes(old)
                with self.assertRaises(ValueError):
                    self.sync(self.receiver)
                self.assertEqual(trust.show(self.receiver, self.channel)["distribution"]["authority"], self.successor)

    def test_recover_without_old_secret_from_prior_checkpoint(self):
        for module in (receipts, status):
            with self.subTest(module=module.__name__):
                self.prepare(module)
                checkpoint = self.path.read_bytes()
                self.issue("stage", self.b)
                self.sync(self.receiver)
                self.sync(self.sender)
                for folder in (self.receiver, self.sender):
                    authority.configure(folder, self.channel, self.pin)
                    with self.assertRaisesRegex(ValueError, "blocked"):
                        self.sync(folder)
                with self.assertRaisesRegex(ValueError, "not current"):
                    self.publish(self.old)
                with self.assertRaisesRegex(ValueError, "not current"):
                    self.read_current()
                shutil.rmtree(self.authority)
                self.path.write_bytes(checkpoint)
                self.approve(recover_through=2)
                self.assertEqual(self.install()["revision"], 3)
                for folder in (self.receiver, self.sender):
                    self.sync(folder)
                    local = trust.show(folder, self.channel)
                    self.assertIsNone(local["active"])
                    self.assertIsNone(local["staged"])
                    self.assertEqual(set(local["revoked"]), {self.a, self.b})
                with self.assertRaisesRegex(ValueError, "no trusted"):
                    self.read_current()
                fresh = self.next.parent / "fresh"
                next_pin = transfer.keygen(fresh, module.KEY)["public_key"]
                for action in ("stage", "activate"):
                    feed.publish(self.inbox, self.channel, self.next, action, next_pin)
                for folder in (self.receiver, self.sender):
                    self.sync(folder)
                self.publish(fresh)
                self.receive()
                self.read_current()

    def test_block_requires_recovery_and_prevents_ordinary_rotation(self):
        self.prepare(status)
        authority.configure(self.receiver, self.channel, self.pin)
        self.approve()
        self.install()
        with self.assertRaisesRegex(ValueError, "blocked"):
            self.sync(self.receiver)
        self.assertFalse(trust.show(self.receiver, self.channel)["distribution_current"])

    def test_offline_follower_catches_up_past_recovery_and_later_rotation(self):
        self.prepare(receipts)
        authority.configure(self.receiver, self.channel, self.pin)
        self.approve(recover_through=1)
        self.install()
        self.sync(self.sender)
        for action in ("stage", "activate"):
            current = feed.publish(self.inbox, self.channel, self.next, action, self.b)
        self.sync(self.sender)
        third = self.root / "third"
        third_pin = transfer.keygen(third, feed.KEY)["public_key"]
        second = self.root / "second-approval"
        authority.approve(self.inbox, self.channel, self.offline, self.successor, third_pin,
                          self.stream, current["digest"], second)
        authority.install(self.inbox, self.channel, third, self.recovery, second)
        for directory in (self.sender, self.receiver):
            self.sync(directory)
            local = trust.show(directory, self.channel)
            self.assertEqual(local["active"], self.b)
            self.assertEqual(local["revoked"], [self.a])
            self.assertEqual(local["distribution"]["authority"], third_pin)
            self.assertEqual(local["distribution"]["former"], [self.pin, self.successor])
        self.publish(self.new)
        self.receive()
        self.read_current()

    def test_wrong_key_or_altered_approval_cannot_change_policy(self):
        self.prepare(receipts)
        self.approve()
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "successor"):
            authority.install(self.inbox, self.channel, self.authority, self.recovery, self.approval)
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            authority.install(self.inbox, self.channel, self.next, self.pin, self.approval)
        records.save(self.approval, records.read(self.approval) | dict(mode="recover"))
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.install()
        self.assertEqual(before, self.path.read_bytes())

    def test_unpinned_or_differently_pinned_follower_does_not_adopt(self):
        self.prepare(status, pin=False)
        other = transfer.keygen(self.root / "other", authority.KEY)["public_key"]
        authority.configure(self.sender, self.channel, self.pin, recovery=other)
        self.approve()
        self.install()
        for folder in (self.sender, self.receiver):
            with self.assertRaises(ValueError):
                self.sync(folder)
            self.assertEqual(trust.show(folder, self.channel)["distribution"]["authority"], self.pin)
        with self.assertRaisesRegex(ValueError, "already pinned"):
            authority.configure(self.sender, self.channel, self.pin, recovery=self.recovery)

    def test_checkpoint_advances_during_approval(self):
        self.prepare(receipts)
        self.approve()
        self.issue("renew")
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            self.install()
        self.assertEqual(before, self.path.read_bytes())

    def test_can_recover_expired_snapshot_but_cannot_rotate_it(self):
        self.prepare(status)
        later = feed.utcnow() + timedelta(hours=2)
        with patch.object(feed, "utcnow", return_value=later):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.approve()
            self.approve(recover_through=1)
            self.install()
            self.sync(self.receiver)
        self.assertIsNone(trust.load(self.receiver, self.channel)["active"])

    def test_no_reused_pins_or_retired_authorities(self):
        self.prepare(receipts)
        for wrong in (self.pin, self.recovery, self.a):
            with self.assertRaises(ValueError):
                authority.approve(self.inbox, self.channel, self.offline, self.pin, wrong,
                                  self.stream, self.digest, self.approval)
        self.approve()
        current = self.install()
        self.sync(self.receiver)
        with self.assertRaisesRegex(ValueError, "reused authority"):
            authority.approve(self.inbox, self.channel, self.offline, self.successor, self.pin, self.stream,
                              current["digest"], self.root / "reused")
        for wrong in (self.recovery, self.pin):
            with self.assertRaises(ValueError):
                feed.publish(self.inbox, self.channel, self.next, "stage", wrong)

    def test_online_signature_cannot_replace_offline_approval(self):
        self.prepare(status)
        self.approve()
        self.install()
        packet = records.read(self.path)
        packet["handoff"]["mode"] = "recover"
        successor = transfer.signing_key(self.next, feed.KEY)
        packet.pop("signature")
        records.save(self.path, transfer.sign(feed.ROTATED_DOMAIN, packet, successor))
        before = (self.receiver / trust.POLICY).read_bytes()
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.sync(self.receiver)
        self.assertEqual(before, (self.receiver / trust.POLICY).read_bytes())

    def test_cli_rotation_with_offline_copy(self):
        self.setup_stream(receipts)
        offline, clean, approval = [self.root / p for p in ("offline", "clean", "approval")]
        copied = self.root / "copy"
        shutil.copytree(self.inbox, copied)
        next_pin = transfer.keygen(clean, feed.KEY)["public_key"]

        def run(*args):
            output = subprocess.check_output([sys.executable, authority.__file__, *args], timeout=15)
            self.assertNotIn(str(self.root).encode(), output)
            return json.loads(output)

        pin = run("keygen", offline)["public_key"]
        run("pin", "receipts", self.receiver, "--authority-key", self.pin, "--recovery-key", pin)
        digest = trust.show(self.receiver, self.channel)["distribution"]["digest"]
        run("approve", "receipts", copied, "--key-dir", offline, "--next-key", next_pin,
            "--authority-key", self.pin, "--digest", digest, "--stream", self.stream, "--approval", approval)
        installed = run("install", "receipts", self.inbox, "--key-dir", clean,
                        "--recovery-key", pin, "--approval", approval)
        self.assertEqual(installed["authority"], next_pin)
        self.assertEqual(self.sync(self.receiver)["authority"], next_pin)
        self.assertEqual(run("block", "receipts", self.receiver, "--authority-key", next_pin)["status"], "blocked")
