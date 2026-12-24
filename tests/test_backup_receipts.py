"""Publisher-to-recovery receipt exchange with disposable keys and loopback TLS."""
from datetime import datetime, timedelta, timezone
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

import backup_receipts as receipts
import backup_state as records
import backup_status
import backup_transfer as transfer
import mirror_tls


class ReceiptTransferTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.directory, self.outbox, self.accepted = [root / n for n in ("records", "exchange", "received")]
        for folder in (self.directory, self.outbox, self.accepted):
            folder.mkdir(mode=0o700)
        self.keys = root / "keys"
        self.pin = transfer.keygen(self.keys, receipts.KEY)["public_key"]
        self.now = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.first = records.snapshot_id(self.now - timedelta(days=1))
        self.latest = records.snapshot_id(self.now - timedelta(hours=1))
        self.publisher, self.target = "1" * 64, "2" * 32
        self.base = dict(schema=1, verified=True, publisher_sha256=self.publisher, target=self.target,
                         recipient="age1" + "q" * 58, encrypted_sha256="a" * 64, sha256="b" * 64,
                         encrypted_bytes=4096, reserved_generation=2)
        self.config = dict(first=self.first, latest=self.latest, directory="/private/remote",
                           recipient=self.base["recipient"], target=self.target)
        self.state = dict(schema=1, destination="/private/source", publisher_sha256=self.publisher,
                          backup=dict(id=self.latest, timestamp=(self.now - timedelta(hours=1)).isoformat(),
                                      sha256=self.base["sha256"], reserved_generation=2),
                          drill=dict(id=self.latest, timestamp=(self.now - timedelta(minutes=55)).isoformat()),
                          replication=self.config)
        self.state_path = self.directory / records.STATE
        records.save(self.state_path, self.state)
        records.save(self.ledger(self.first), dict(self.base, id=self.first, reserved_generation=1))
        records.save(self.ledger(self.latest), dict(self.base, id=self.latest))
        self.packet = self.outbox / receipts.PACKET
        self.output = self.accepted / receipts.PACKET

    def ledger(self, name):
        return self.directory / ("replica-" + name + ".json")

    def publish(self):
        with patch.object(receipts, "utcnow", return_value=self.now):
            return receipts.publish(self.directory, self.keys, self.outbox)

    def receive(self, **changes):
        args = dict(destination=self.accepted, public=self.pin, publisher=self.publisher, target=self.target,
                    inbox=None if "url" in changes else self.outbox)
        with patch.object(receipts, "utcnow", return_value=self.now):
            return receipts.receive(**(args | changes))

    def test_signed_receipts_require_consistent_policy_history(self):
        coverage = dict(bootstrap_root_sha256="0" * 64, root_sha256="0" * 64,
                        working_timestamp_sha256="1" * 64, scope="profile",
                        generation=1, root_version=1, stores={})
        prior = dict(sequence=3, digest="a" * 64, history=["1" * 64])
        current = dict(sequence=4, digest="b" * 64, history=["1" * 64, "2" * 64])
        def update(name, trust):
            item = records.read(self.ledger(name))
            item["coverage"] = dict(coverage, publisher_trust=trust)
            records.save(self.ledger(name), item)

        update(self.first, prior)
        for invalid in (dict(current, sequence=2), dict(current, sequence=3),
                        dict(current, history=["2" * 64]), dict(current, sequence=True)):
            update(self.latest, invalid)
            with self.assertRaisesRegex(ValueError, "publisher trust"):
                self.publish()
        update(self.latest, current)
        self.publish()
        self.receive()
        packet = receipts.load(self.output, self.pin, self.now)
        self.assertEqual(packet["receipts"][self.latest]["coverage"]["publisher_trust"], current)

    def test_backfill_and_retirement_with_archived_evidence(self):
        self.assertEqual(self.publish()["count"], 2)
        self.assertNotIn(b"/private/", self.packet.read_bytes())
        self.assertEqual(self.receive()["status"], "received")
        self.assertFalse(self.output.stat().st_mode & 0o077)
        self.assertEqual(self.receive()["status"], "unchanged")
        self.assertEqual(set(receipts.load(self.output, self.pin, self.now)["receipts"]), {self.first, self.latest})
        saved = self.ledger(self.first)
        pending = self.directory / ("retiring-" + saved.name)
        saved.rename(pending)
        self.now += timedelta(minutes=1)
        with self.assertRaisesRegex(ValueError, "interrupted"):
            self.publish()
        held = self.root / "held"
        pending.rename(held)
        with self.assertRaisesRegex(ValueError, "unverified"):
            self.publish()
        held.rename(self.directory / ("retired-" + saved.name))
        self.assertEqual(self.publish()["count"], 1)
        self.assertEqual(self.receive()["count"], 1)
        self.assertTrue(self.output.exists())
        self.now += timedelta(minutes=1)
        (self.directory / ("retired-" + saved.name)).rename(saved)
        with self.assertRaisesRegex(ValueError, "historical"):
            self.publish()

    def test_new_capture_advances_inventory_and_drill_time_cannot_regress(self):
        self.publish()
        self.receive()
        self.now += timedelta(minutes=5)
        captured = self.now - timedelta(minutes=3)
        name = records.snapshot_id(captured)
        records.save(self.ledger(name), dict(self.base, id=name, reserved_generation=3))
        self.config["latest"] = name
        self.state["backup"].update(id=name, timestamp=captured.isoformat(), reserved_generation=3)
        self.state["drill"].update(id=name, timestamp=self.now.isoformat())
        records.save(self.state_path, self.state)
        self.publish()
        self.assertEqual(self.receive()["latest"], name)
        self.assertEqual(len(receipts.load(self.output, self.pin, self.now)["receipts"]), 3)
        self.now += timedelta(minutes=1)
        self.state["drill"]["timestamp"] = captured.isoformat()
        records.save(self.state_path, self.state)
        with self.assertRaisesRegex(ValueError, "drill time"):
            self.publish()

    def test_no_unverified_mismatched_or_unexpected_fields_exported(self):
        latest = self.ledger(self.latest)
        original = records.read(latest)
        for change in (dict(verified=False), dict(sha256="0" * 64), dict(publisher_sha256="0" * 64),
                       dict(target="0" * 32), dict(extra="private"), dict(coverage={"secret": "private"})):
            records.save(latest, original | change)
            with self.assertRaises(ValueError):
                self.publish()
        records.save(latest, original)
        records.save(self.state_path, self.state | dict(drill=dict(self.state["drill"], id=self.first)))
        with self.assertRaisesRegex(ValueError, "must agree"):
            self.publish()
        self.assertFalse(self.packet.exists())

    def test_foreign_pins_and_corruption_preserve_last_good_file(self):
        self.publish()
        self.receive()
        before = self.output.read_bytes()
        other = transfer.keygen(self.root / "other", receipts.KEY)["public_key"]
        for change in (dict(publisher="a" * 64), dict(target="b" * 32), dict(public=other)):
            with self.assertRaises(ValueError):
                self.receive(**change)
        packet = records.read(self.packet)
        packet["receipts"][self.first]["reserved_generation"] = 2
        records.save(self.packet, packet)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.receive()
        self.assertEqual(before, self.output.read_bytes())
        self.packet.write_bytes(b" " * (receipts.MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "size"):
            self.receive()
        self.assertEqual(before, self.output.read_bytes())

    def test_status_key_and_message_domains_are_separate(self):
        with self.assertRaises(ValueError):
            backup_status.publish(self.directory, self.keys, self.outbox)
        self.publish()
        packet = records.read(self.packet)
        data = {k: packet[k] for k in receipts.FIELDS}
        key = transfer.signing_key(self.keys, receipts.KEY)
        records.save(self.packet, transfer.sign(backup_status.DOMAIN, data, key))
        with self.assertRaisesRegex(ValueError, "signature"):
            self.receive()

    def test_future_expiry_and_replay_across_restart(self):
        self.publish()
        initial = self.packet.read_bytes()
        self.now -= timedelta(seconds=1)
        with self.assertRaisesRegex(ValueError, "times"):
            self.receive()
        self.now += timedelta(hours=2)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.receive()
        self.publish()
        self.receive()
        newer = self.output.read_bytes()
        self.packet.write_bytes(initial)
        with self.assertRaisesRegex(ValueError, "replay"):
            self.receive(max_minutes=180)
        self.assertEqual(self.output.read_bytes(), newer)

    def test_fresh_signature_cannot_rewrite_receipt_or_rewind_latest(self):
        self.publish()
        self.receive()
        packet = records.read(self.packet)
        payload = {k: packet[k] for k in receipts.FIELDS}
        self.now += timedelta(minutes=2)
        payload["issued_at"] = self.now.isoformat()
        key = transfer.signing_key(self.keys, receipts.KEY)
        payload["receipts"][self.latest]["encrypted_sha256"] = "c" * 64
        records.save(self.packet, transfer.sign(receipts.DOMAIN, payload, key))
        with self.assertRaisesRegex(ValueError, "changed"):
            self.receive()
        del payload["receipts"][self.latest]
        payload.update(latest=self.first, captured_at=(self.now - timedelta(days=1, minutes=2)).isoformat())
        records.save(self.packet, transfer.sign(receipts.DOMAIN, payload, key))
        with self.assertRaisesRegex(ValueError, "backwards"):
            self.receive()

    def test_locks_and_isolation(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.publish()
        finally:
            os.close(fd)
        with self.assertRaisesRegex(ValueError, "separate"):
            receipts.publish(self.directory, self.keys, self.directory)
        self.publish()
        with self.assertRaisesRegex(ValueError, "separate"):
            self.receive(destination=self.outbox)
        self.output.symlink_to(self.state_path)
        with self.assertRaises(ValueError):
            self.receive()
        self.assertEqual(records.read(self.state_path), self.state)

    def test_https_and_receive_cli(self):
        result = subprocess.check_output([sys.executable, receipts.__file__, "publish", "--records", self.directory,
                                          "--key-dir", self.keys, "--outbox", self.outbox], timeout=15)
        self.assertEqual(json.loads(result)["status"], "published")
        tls = self.root / "tls"
        mirror_tls.initialize(tls)
        packet = self.packet

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                data = packet.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = mirror_tls.context(tls).wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        url = f"https://127.0.0.1:{server.server_port}/{receipts.PACKET}"
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.receive(url=url)
        args = [sys.executable, receipts.__file__, "receive", "--url", url, "--ca-file", tls / "ca.pem",
                "--destination", self.accepted, "--public-key", self.pin,
                "--publisher-sha256", self.publisher, "--target", self.target]
        self.assertEqual(json.loads(subprocess.check_output(args, timeout=15))["status"], "received")
        self.assertEqual(self.output.read_bytes(), self.packet.read_bytes())
