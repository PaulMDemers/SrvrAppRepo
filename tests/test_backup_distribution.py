"""Signed transfer policy distribution across isolated sender and receiver directories."""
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

import backup_distribution as feed
import backup_receipts as receipts
import backup_state as records
import backup_status as status
import backup_transfer as transfer
import backup_trust as trust
import mirror_tls
from tests.test_backup_trust import TransferFixture


class DistributionFixture(TransferFixture):
    def setup_stream(self, module, *, follow=True):
        self.enroll(module)
        base = self.outbox.parent
        self.authority = base / "authority"
        self.inbox = base / "policies"
        self.inbox.mkdir(mode=0o700)
        self.pin = transfer.keygen(self.authority, feed.KEY)["public_key"]
        self.path = self.inbox / feed.filename(self.channel)
        self.stream = self.issue("init", self.a)["stream"]
        self.bootstrap = dict(authority=self.pin, stream=self.stream, minimum=1)
        if follow:
            for directory in (self.sender, self.receiver):
                self.sync(directory, **self.bootstrap)

    def issue(self, action, key=None):
        return feed.publish(self.inbox, self.channel, self.authority, action, key)

    def sync(self, directory, **options):
        return feed.sync(directory, self.channel, inbox=self.inbox, **options)


class DistributionTest(DistributionFixture):
    def test_rotate_and_catch_up_offline_receiver(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.setup_stream(module)
                self.assertEqual(self.sync(self.receiver)["status"], "unchanged")
                self.issue("stage", self.b)
                self.sync(self.sender)
                self.assertEqual(trust.show(self.sender, self.channel)["staged"], self.b)
                with self.assertRaisesRegex(ValueError, "not active"):
                    self.publish(self.new)
                self.issue("activate", self.b)
                self.sync(self.sender)
                self.publish(self.new)
                with self.assertRaisesRegex(ValueError, "no trusted"):
                    self.receive()
                self.assertEqual(self.sync(self.receiver)["revision"], 3)
                self.receive()
                self.read_current()
                self.assertEqual(trust.show(self.receiver, self.channel)["retired"], [self.a])
                with self.assertRaisesRegex(ValueError, "not active"):
                    self.publish(self.old)

    def test_emergency_revoke_and_recover_both_channels(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.setup_stream(module)
                self.issue("revoke", self.a)
                for directory in (self.receiver, self.sender):
                    self.sync(directory)
                    self.assertEqual(trust.show(directory, self.channel)["revoked"], [self.a])
                for operation in (self.read_current, self.receive, lambda: self.publish(self.old)):
                    with self.assertRaises(ValueError):
                        operation()
                self.issue("stage", self.b)
                self.issue("activate", self.b)
                for directory in (self.receiver, self.sender):
                    self.sync(directory)
                self.publish(self.new)
                self.receive()
                self.read_current()

    def test_local_revocation_wins_over_following_and_renewal(self):
        self.setup_stream(status)
        with self.assertRaisesRegex(ValueError, "authority"):
            self.change(self.receiver, "stage", self.b)
        self.change(self.receiver, "revoke", self.a)
        self.issue("renew")
        self.sync(self.receiver)
        self.assertIsNone(trust.show(self.receiver, self.channel)["active"])
        with self.assertRaisesRegex(ValueError, "no trusted"):
            self.read_current()
        self.issue("revoke", self.a)
        self.sync(self.receiver)
        self.assertEqual(trust.show(self.receiver, self.channel)["revoked"], [self.a])

    def test_rejects_wrong_bootstrap_and_authority_as_signer(self):
        self.setup_stream(receipts, follow=False)
        before = (self.receiver / trust.POLICY).read_bytes()
        for wrong in (dict(authority=self.a), dict(authority=self.b), dict(minimum=2), dict(stream="f" * 64)):
            with self.assertRaises(ValueError):
                self.sync(self.receiver, **(self.bootstrap | wrong))
        self.assertEqual((self.receiver / trust.POLICY).read_bytes(), before)
        with self.assertRaisesRegex(ValueError, "separate distribution"):
            self.issue("stage", self.pin)
        self.sync(self.receiver, **self.bootstrap)
        with self.assertRaisesRegex(ValueError, "already follows"):
            self.sync(self.receiver, **self.bootstrap)

    def test_replay_tampering_and_conflicting_revision_leave_state_unchanged(self):
        self.setup_stream(receipts)
        original = self.path.read_bytes()
        self.issue("stage", self.b)
        self.sync(self.receiver)
        accepted = (self.receiver / trust.POLICY).read_bytes()
        current = records.read(self.path)
        self.path.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.sync(self.receiver)
        records.save(self.path, current | dict(active=None))
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            self.sync(self.receiver)
        key = transfer.signing_key(self.authority, feed.KEY)
        payload = {k: current[k] for k in feed.FIELDS}
        for change, message in ((dict(staged=None), "conflicting"), (dict(channel="status"), "channel"),
                                (dict(revision=3), "time moved"), (dict(staged=self.a), "history"),
                                (dict(stream="c" * 64), "wrong distribution")):
            records.save(self.path, transfer.sign(feed.DOMAIN, payload | change, key))
            with self.assertRaisesRegex(ValueError, message):
                self.sync(self.receiver)
        self.path.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "encoding"):
            self.sync(self.receiver)
        self.assertEqual((self.receiver / trust.POLICY).read_bytes(), accepted)

    def test_expiry_blocks_live_operations_and_renewal_restores_them(self):
        self.setup_stream(status)
        issued = records.timestamp(records.read(self.path)["issued_at"])
        with patch.object(feed, "utcnow", return_value=issued - timedelta(seconds=1)):
            with self.assertRaisesRegex(ValueError, "future"):
                self.sync(self.receiver)
        with patch.object(feed, "utcnow", return_value=issued + timedelta(hours=1)):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.sync(self.receiver)
        with patch.object(trust, "datetime") as clock:
            clock.now.return_value = issued + timedelta(hours=1)
            self.assertFalse(trust.show(self.receiver, self.channel)["distribution_current"])
            for operation in (self.read_current, self.receive, lambda: self.publish(self.old)):
                with self.assertRaisesRegex(ValueError, "not current"):
                    operation()
        self.issue("renew")
        for directory in (self.sender, self.receiver):
            self.sync(directory)
        self.publish(self.old)
        self.receive()
        self.read_current()

    def test_damaged_packet_does_not_prevent_revocation(self):
        self.setup_stream(receipts)
        self.output.write_bytes(b"invalid")
        self.issue("revoke", self.a)
        self.sync(self.receiver)
        self.assertIsNone(trust.show(self.receiver, self.channel)["active"])

    def test_poll_rechecks_state_after_fetch_and_preserves_concurrent_revoke(self):
        self.setup_stream(status)
        self.issue("renew")
        fetch = transfer.fetch

        def fetch_and_revoke(*args, **kwargs):
            packet = fetch(*args, **kwargs)
            self.change(self.receiver, "revoke", self.a)
            return packet

        with patch.object(transfer, "fetch", fetch_and_revoke):
            self.sync(self.receiver)
        self.assertEqual(trust.show(self.receiver, self.channel)["revoked"], [self.a])
        with self.assertRaises(ValueError):
            self.read_current()

    def test_renewal_worker_retains_revocations_and_refuses_wrong_authority(self):
        self.setup_stream(receipts)
        self.issue("revoke", self.a)
        before = self.path.read_bytes()
        other = self.root / "other"
        transfer.keygen(other, feed.KEY)
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            feed.publish(self.inbox, self.channel, other, "renew")
        with transfer.locked(self.inbox), self.assertRaises(BlockingIOError):
            self.issue("renew")
        self.assertEqual(self.path.read_bytes(), before)
        output = io.StringIO()
        argv = [feed.__file__, "renew", "receipts", str(self.inbox), "--key-dir", str(self.authority),
                "--every-minutes", "15"]
        with patch.object(sys, "argv", argv), redirect_stdout(output), \
                patch.object(feed.time, "sleep", side_effect=KeyboardInterrupt) as sleep:
            with self.assertRaises(KeyboardInterrupt):
                feed.main()
        sleep.assert_called_once_with(900)
        self.assertEqual(json.loads(output.getvalue())["revision"], 3)
        self.sync(self.receiver)
        self.assertEqual(trust.show(self.receiver, self.channel)["revoked"], [self.a])

    def test_https_and_private_ca(self):
        self.setup_stream(status, follow=False)
        tls = self.root / "tls"
        mirror_tls.initialize(tls)
        path = self.path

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
        url = f"https://127.0.0.1:{server.server_port}/policy"
        with self.assertRaises(ssl.SSLCertVerificationError):
            feed.sync(self.receiver, self.channel, url=url, **self.bootstrap)
        feed.sync(self.receiver, self.channel, url=url, ca_file=tls / "ca.pem", **self.bootstrap)
        self.issue("revoke", self.a)
        feed.sync(self.receiver, self.channel, url=url, ca_file=tls / "ca.pem")
        with self.assertRaises(ValueError):
            self.read_current()

    def test_cli_and_periodic_sync_retries(self):
        self.enroll(receipts)
        front = [sys.executable, feed.__file__]
        directory = self.root / "published"
        directory.mkdir(mode=0o700)
        authority = self.root / "authority"

        def cli(*args):
            return json.loads(subprocess.check_output([*front, *args], timeout=15))

        pin = cli("keygen", authority)["public_key"]
        publish = ["receipts", directory, "--key-dir", authority]
        initial = cli("init", *publish, "--public-key", self.a)
        receive = ["receipts", self.receiver, "--inbox", directory]
        cli("enroll", *receive, "--authority-key", pin, "--stream", initial["stream"], "--min-revision", "1")
        cli("renew", *publish)
        path = directory / feed.filename(self.channel)
        packet = path.read_bytes()
        self.assertNotIn(str(self.root).encode(), packet)
        path.unlink()
        output = io.StringIO()

        def advance(seconds):
            self.assertEqual(seconds, 120)
            if len(output.getvalue().splitlines()) == 1:
                path.write_bytes(packet)
                path.chmod(0o600)
            else:
                raise KeyboardInterrupt

        argv = [feed.__file__, "sync", *map(str, receive), "--every-minutes", "2"]
        with patch.object(sys, "argv", argv), patch.object(feed.time, "sleep", advance), redirect_stdout(output):
            with self.assertRaises(KeyboardInterrupt):
                feed.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()], ["error", "updated"])
        self.assertNotIn(str(self.root), output.getvalue())

    def test_unattended_keyring_activation_and_no_fallback(self):
        for module in (status, receipts):
            with self.subTest(module=module.__name__):
                self.setup_stream(module)
                keyring = self.outbox.parent / "keyring"
                keyring.mkdir(mode=0o700)
                self.old.rename(keyring / self.a)
                source = ["--status-dir", self.reports] if module is status else ["--records", self.source]
                argv = [sys.executable, module.__file__, "publish", *source, "--outbox", self.outbox,
                        "--trust-dir", self.sender, "--keyring-dir", keyring]
                self.issue("stage", self.b)
                self.sync(self.sender)
                self.sync(self.receiver)
                subprocess.check_output(argv, timeout=15)
                self.assertEqual(trust.show(self.sender, self.channel)["packet_key"], self.a)
                prior = (self.outbox / module.PACKET).read_bytes()
                self.issue("activate", self.b)
                self.sync(self.sender)
                failed = subprocess.run(argv, capture_output=True, timeout=15)
                self.assertEqual(failed.returncode, 1)
                self.assertEqual((self.outbox / module.PACKET).read_bytes(), prior)
                self.new.rename(keyring / self.b)
                subprocess.check_output(argv, timeout=15)
                with patch.object(self, "now", feed.utcnow()):
                    self.receive()
                    self.assertEqual(trust.show(self.receiver, self.channel)["packet_key"], self.b)
                    self.sync(self.receiver)
                    self.read_current()
                self.issue("revoke", self.b)
                self.sync(self.sender)
                failed = subprocess.run(argv, capture_output=True, timeout=15)
                self.assertEqual(failed.returncode, 1)
                self.assertIn(b"no active", failed.stdout)
