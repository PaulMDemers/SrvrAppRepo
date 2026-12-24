"""Recovery feed tests use disposable signers, private mounts and loopback HTTPS."""
from contextlib import redirect_stdout
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import ssl
import subprocess
import sys
from threading import Thread
from unittest.mock import patch

import backup_recovery as recovery
import backup_recovery_feed as feed
import backup_receipts as receipts
import backup_state as records
import backup_status as status
import backup_transfer as transfer
import backup_trust as trust
import mirror_tls
from tests.test_backup_recovery import RecoveryFixture


class RecoveryFeedTest(RecoveryFixture):
    def setup_feed(self, module, enroll=True):
        self.start(module)
        base = self.outbox.parent
        self.approver = base / "approver"
        self.exchange = base / "exchange"
        self.exchange.mkdir(mode=0o700)
        self.log = self.exchange / feed.filename(self.channel)
        self.approver_pin = transfer.keygen(self.approver, feed.KEY)["public_key"]
        result = self.issue_event("init", self.recovery)
        self.bootstrap_feed = dict(approver=self.approver_pin, digest=result["digest"])
        if enroll:
            for directory in (self.receiver, self.sender):
                self.pull(directory, **self.bootstrap_feed)

    def issue_event(self, action, pin, change=None):
        return feed.publish(self.exchange, self.channel, self.approver, self.stream, action, pin,
                            authority=self.pin, change=change)

    def pull(self, directory, **options):
        return feed.sync(directory, self.channel, inbox=self.exchange, **options)

    def test_planned_rotation_and_subsequent_authority_handoff(self):
        for module in (receipts, status):
            with self.subTest(module=module.__name__):
                self.setup_feed(module)
                self.rotate_authority()
                self.propose()
                self.sign_change()
                before = self.output.read_bytes()
                self.issue_event("change", self.replacement, self.change)
                for folder in (self.sender, self.receiver):
                    result = self.pull(folder)
                    self.assertEqual(result["recovery_key"], self.replacement)
                    self.assertEqual(result["applied"], 1)
                    saved = (folder / trust.POLICY).read_bytes()
                    self.assertEqual(self.pull(folder)["status"], "unchanged")
                    self.assertEqual((folder / trust.POLICY).read_bytes(), saved)
                self.offline, self.recovery = self.new_offline, self.replacement
                self.rotate_authority([self.change])
                self.assertEqual(before, self.output.read_bytes())
                self.read_current()

    def test_revoke_is_applied_before_independent_emergency_confirmation(self):
        for module in (receipts, status):
            with self.subTest(module=module.__name__):
                self.setup_feed(module)
                self.issue_event("revoke", self.recovery)
                self.assertEqual(self.pull(self.sender)["applied"], 1)
                self.propose(emergency=True)
                self.issue_event("change", self.replacement, self.request)
                for folder in (self.sender, self.receiver):
                    result = self.pull(folder)
                    self.assertEqual(result["status"], "confirmation-required")
                    self.assertEqual((result["applied"], result["seen"]), (1, 2))
                    self.assertIsNone(result["recovery_key"])
                    self.assertEqual(self.pull(folder, confirm=self.a)["status"], "confirmation-required")
                    local = trust.show(folder, self.channel)
                    self.assertEqual(local["recovery_pending"], self.recovery)
                    self.assertEqual(local["recovery_revoked"], [self.recovery])
                    self.assertEqual(self.pull(folder, confirm=self.replacement)["applied"], 2)
                    self.assertEqual(self.pull(folder)["recovery_key"], self.replacement)

    def test_rollback_fork_and_corruption_preserve_local_policy(self):
        self.setup_feed(status)
        first = self.log.read_bytes()
        self.propose()
        self.sign_change()
        self.issue_event("change", self.replacement, self.change)
        self.pull(self.receiver)
        before = (self.receiver / trust.POLICY).read_bytes()
        packet = records.read(self.log)
        records.save(self.log, packet | dict(events=[]))
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.pull(self.receiver)
        self.log.write_bytes(first)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.pull(self.receiver)
        self.issue_event("revoke", self.recovery)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.pull(self.receiver)
        self.log.write_bytes(b" " * (feed.LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "size"):
            self.pull(self.receiver)
        self.assertEqual((self.receiver / trust.POLICY).read_bytes(), before)

    def test_unconfirmed_candidate_revoked_before_next_poll(self):
        self.setup_feed(receipts)
        self.issue_event("revoke", self.recovery)
        self.propose(emergency=True)
        self.issue_event("change", self.replacement, self.request)
        self.assertEqual(self.pull(self.sender)["status"], "confirmation-required")
        self.issue_event("revoke", self.replacement)
        other = self.root / "another"
        pin = transfer.keygen(other, recovery.KEY)["public_key"]
        change = self.root / "another.json"
        recovery.request(self.channel, other, self.stream, self.pin, self.replacement, change, emergency=True)
        self.issue_event("change", pin, change)
        for folder in (self.sender, self.receiver):
            result = self.pull(folder)
            self.assertEqual((result["applied"], result["seen"]), (3, 4))
            self.assertIsNone(result["recovery_key"])
            self.assertEqual(trust.show(folder, self.channel)["recovery_revoked"], [self.recovery, self.replacement])
            self.assertEqual(self.pull(folder, confirm=pin)["recovery_key"], pin)

    def test_missed_planned_changes_and_revocation_of_retired_key(self):
        self.setup_feed(status)
        self.propose()
        self.sign_change()
        self.issue_event("change", self.replacement, self.change)
        third = self.root / "third"
        pin = transfer.keygen(third, recovery.KEY)["public_key"]
        request, change = self.root / "third-request", self.root / "third-change"
        recovery.request(self.channel, third, self.stream, self.pin, self.replacement, request)
        recovery.endorse(self.channel, self.new_offline, self.stream, self.pin, pin, request, change)
        self.issue_event("change", pin, change)
        head = self.issue_event("revoke", self.recovery)
        result = self.pull(self.receiver)
        self.assertEqual(result["applied"], 3)
        self.assertEqual(result["digest"], head["digest"])
        self.assertEqual(result["recovery_key"], pin)
        self.assertEqual(trust.show(self.receiver, self.channel)["recovery_revoked"], [self.recovery])

    def test_approver_cannot_be_used_as_transfer_key(self):
        self.setup_feed(receipts)
        self.issue("stage", self.approver_pin)
        with self.assertRaisesRegex(ValueError, "separate"):
            self.sync(self.receiver)

    def test_missing_endorsement_wrong_key_or_stream_cannot_publish(self):
        self.setup_feed(status)
        self.propose()
        original = self.log.read_bytes()
        with self.assertRaises(ValueError):
            self.issue_event("change", self.replacement, self.request)
        self.sign_change()
        with self.assertRaises(ValueError):
            self.issue_event("change", self.a, self.change)
        with patch.object(self, "stream", "e" * 64), self.assertRaises(ValueError):
            self.issue_event("change", self.replacement, self.change)
        with patch.object(self, "pin", self.successor), self.assertRaises(ValueError):
            self.issue_event("change", self.replacement, self.change)
        with self.assertRaises(ValueError):
            self.issue_event("revoke", self.b)
        self.assertEqual(self.log.read_bytes(), original)

    def test_late_join_requires_pinned_head_and_imports_history(self):
        self.setup_feed(receipts, enroll=False)
        self.propose()
        self.sign_change()
        current = self.issue_event("change", self.replacement, self.change)
        with self.assertRaisesRegex(ValueError, "independently pinned"):
            self.pull(self.sender, approver=self.approver_pin, digest=current["digest"])
        self.apply(self.sender)
        with self.assertRaisesRegex(ValueError, "digest"):
            self.pull(self.sender, **self.bootstrap_feed)
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.pull(self.sender, approver=self.b, digest=current["digest"])
        self.pull(self.sender, approver=self.approver_pin, digest=current["digest"])
        with self.assertRaisesRegex(ValueError, "already following"):
            self.pull(self.sender, approver=self.approver_pin, digest=current["digest"])
        self.assertEqual(trust.show(self.sender, self.channel)["recovery_retired"], [self.recovery])

    def test_concurrent_local_revocation_wins(self):
        self.setup_feed(receipts)
        self.propose()
        self.sign_change()
        self.issue_event("change", self.replacement, self.change)
        fetch = transfer.fetch

        def interrupt(*args, **kwargs):
            packet = fetch(*args, **kwargs)
            recovery.update(self.receiver, self.channel, self.pin, self.recovery)
            return packet

        with patch.object(transfer, "fetch", interrupt), self.assertRaisesRegex(ValueError, "wrong current"):
            self.pull(self.receiver)
        local = trust.show(self.receiver, self.channel)
        self.assertNotIn("recovery_key", local)
        self.assertEqual(local["recovery_pending"], self.recovery)

    def test_expired_change_pauses_handoff_until_local_catchup(self):
        self.setup_feed(status)
        self.propose()
        self.sign_change()
        self.issue_event("change", self.replacement, self.change)
        with patch.object(recovery, "utcnow", return_value=recovery.utcnow() + timedelta(days=2)):
            self.assertEqual(self.pull(self.receiver)["status"], "expired")
            self.assertEqual(trust.show(self.receiver, self.channel)["recovery_key"], self.recovery)
            self.approve()
            self.install()
            with self.assertRaisesRegex(ValueError, "unresolved"):
                self.sync(self.receiver)
            self.request.unlink()
            self.change.unlink()
            self.propose()
            self.sign_change()
            self.apply(self.receiver)
            self.assertEqual(self.pull(self.receiver)["applied"], 1)

    def test_loopback_https_with_private_ca(self):
        self.setup_feed(receipts)
        self.issue_event("revoke", self.recovery)
        path = self.log
        tls = self.root / "tls"
        mirror_tls.initialize(tls)

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(path.read_bytes())

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = mirror_tls.context(tls).wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        url = f"https://127.0.0.1:{server.server_port}/recovery"
        with self.assertRaises(ssl.SSLCertVerificationError):
            feed.sync(self.receiver, self.channel, url=url)
        result = feed.sync(self.receiver, self.channel, url=url, ca_file=tls / "ca.pem")
        self.assertIsNone(result["recovery_key"])

    def test_cli_and_retrying_worker(self):
        self.start(status)
        keys, log = self.root / "approver", self.root / "log"
        log.mkdir(mode=0o700)

        def cli(*args):
            return json.loads(subprocess.check_output([sys.executable, feed.__file__, *args], timeout=15))

        pin = cli("keygen", keys)["public_key"]
        sender = ["status", log, "--key-dir", keys, "--stream", self.stream]
        initial = cli("init", *sender, "--recovery-key", self.recovery)
        cli("enroll", "status", self.receiver, "--approver-key", pin, "--digest", initial["digest"], "--inbox", log)
        cli("revoke", *sender, "--recovery-key", self.recovery)
        path = log / feed.filename(self.channel)
        packet = path.read_bytes()
        self.assertNotIn(str(self.root).encode(), packet)
        self.assertNotIn(b"PRIVATE KEY", packet)
        path.unlink()
        output = io.StringIO()

        def advance(seconds):
            self.assertEqual(seconds, 120)
            if len(output.getvalue().splitlines()) == 1:
                path.write_bytes(packet)
                path.chmod(0o600)
            else:
                raise KeyboardInterrupt

        argv = [feed.__file__, "sync", "status", str(self.receiver), "--inbox", str(log), "--every-minutes", "2"]
        with patch.object(sys, "argv", argv), patch.object(feed.time, "sleep", advance), redirect_stdout(output):
            with self.assertRaises(KeyboardInterrupt):
                feed.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()], ["error", "updated"])
        self.assertNotIn(str(self.root), output.getvalue())
