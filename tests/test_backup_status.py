"""Signed recovery reports over a mounted exchange and loopback HTTPS."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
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

import backup_state as records
import backup_status as transfer
import mirror_tls


class StatusTransferTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.status, self.outbox, self.destination, self.records = [
            root / name for name in ("reports", "exchange", "received", "records")]
        for path in (self.status, self.outbox, self.destination, self.records):
            path.mkdir(mode=0o700)
        self.keys = root / "keys"
        self.pin = transfer.keygen(self.keys)["public_key"]
        self.source = self.status / records.OFFSITE_STATUS
        self.packet = self.outbox / transfer.PACKET
        self.received = self.destination / transfer.PACKET
        self.now = datetime.now(timezone.utc) - timedelta(minutes=5)
        captured = self.now - timedelta(hours=2)
        self.name = name = records.snapshot_id(captured)
        self.publisher = "a" * 64
        target = "b" * 32
        config = dict(first=name, latest=name, target=target, directory="remote", recipient="age1" + "q" * 58)
        records.save(self.records / records.STATE, dict(schema=1, publisher_sha256=self.publisher,
                                                      destination="copies", replication=config))
        self.ledger = self.records / ("replica-" + name + ".json")
        records.save(self.ledger, dict(schema=1, verified=True, publisher_sha256=self.publisher,
                                      recipient=config["recipient"], target=target, sha256="c" * 64,
                                      encrypted_bytes=1024, id=name, encrypted_sha256="d" * 64, reserved_generation=3))
        stamp = (self.now - timedelta(hours=1)).isoformat()
        success = dict(id=name, timestamp=stamp, reserved_generation=3, encrypted_sha256="d" * 64, expired=False)
        self.job = dict(schema=1, publisher_sha256=self.publisher, target=target, attempted_at=stamp,
                        interval_hours=168, status="ok", phase="complete", last_success=success)
        records.save(self.source, self.job)

    def publish(self):
        with patch.object(transfer, "utcnow", return_value=self.now):
            return transfer.publish(self.status, self.keys, self.outbox)

    def receive(self, **options):
        if "url" not in options:
            options["inbox"] = self.outbox
        with patch.object(transfer, "utcnow", return_value=self.now):
            return transfer.receive(self.records, self.destination, self.pin, **options)

    def health(self, max_minutes=60, max_hours=174):
        report = dict(publisher_sha256=self.publisher, alerts=[])
        transfer.health(self.records, self.received, self.now, report, max_hours, self.pin, max_minutes)
        return {item["code"] for item in report["alerts"]}

    def test_heartbeat_freshness_independent_of_drill_and_duplicate(self):
        self.assertEqual(self.health(), {"offsite-status-missing"})
        self.publish()
        self.assertEqual(self.receive()["status"], "received")
        self.assertFalse(self.health())
        saved = self.received.read_bytes()
        self.now += timedelta(minutes=20)
        self.assertEqual(self.receive()["status"], "unchanged")
        self.assertEqual(self.received.read_bytes(), saved)
        self.now += timedelta(minutes=41)
        self.assertEqual(self.health(), {"offsite-status-stale"})
        with self.assertRaisesRegex(ValueError, "stale"):
            self.receive()
        self.publish()
        self.receive()
        self.assertFalse(self.health())
        self.assertEqual(self.health(max_hours=1), {"offsite-drill-stale"})

    def test_old_success_cannot_replace_newer_failure(self):
        self.publish()
        old = self.packet.read_bytes()
        self.receive()
        self.now += timedelta(minutes=1)
        failed = self.job | dict(attempted_at=self.now.isoformat(), status="failed", phase="restore")
        records.save(self.source, failed)
        self.publish()
        self.receive()
        expected = self.received.read_bytes()
        self.assertEqual(self.health(), {"offsite-drill-failed"})
        self.packet.write_bytes(old)
        with self.assertRaisesRegex(ValueError, "replay"):
            self.receive()
        self.packet.unlink()
        self.now += timedelta(minutes=1)
        records.save(self.source, self.job)
        self.publish()
        with self.assertRaisesRegex(ValueError, "older"):
            self.receive()
        self.assertEqual(self.received.read_bytes(), expected)

    def test_running_attempt_can_finish_but_cannot_reopen(self):
        running = self.job | dict(status="running", phase="selection")
        del running["last_success"]
        for job in (running, running | dict(phase="restore"), self.job):
            records.save(self.source, job)
            self.publish()
            self.receive()
            self.now += timedelta(seconds=1)
        records.save(self.source, running)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.publish()
        self.assertFalse(self.health())

    def test_bad_signatures_unsigned_reports_and_wrong_key_fail_closed(self):
        self.publish()
        self.receive()
        original = self.received.read_bytes()
        packet = records.read(self.packet)
        alternate = transfer.keygen(self.root / "other")["public_key"]
        with self.assertRaisesRegex(ValueError, "signature"):
            transfer.receive(self.records, self.destination, alternate, inbox=self.outbox)
        modified = dict(packet, report=self.job | dict(interval_hours=24))
        for bad in (modified, self.job, dict(packet, signature="0" * 128), dict(packet, schema=2)):
            records.save(self.packet, bad)
            with self.assertRaises(ValueError):
                self.receive()
        self.assertEqual(self.received.read_bytes(), original)
        records.save(self.received, modified)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.health()

    def test_foreign_series_and_receipt_conflict_refused(self):
        for change in (dict(publisher_sha256="1" * 64), dict(target="2" * 32),
                       dict(last_success=self.job["last_success"] | dict(reserved_generation=9))):
            records.save(self.source, self.job | change)
            self.publish()
            with self.assertRaises(ValueError):
                self.receive()
            self.assertFalse(self.received.exists())
            self.packet.unlink()

    def test_limits_key_isolation_and_unknown_fields(self):
        with self.assertRaises(FileExistsError):
            transfer.keygen(self.keys)
        with self.assertRaisesRegex(ValueError, "separate"):
            transfer.publish(self.status, self.keys, self.keys)
        records.save(self.source, self.job | dict(identity="/private/recovery.key"))
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.publish()
        self.assertFalse(self.packet.exists())
        records.save(self.source, self.job)
        self.publish()
        self.assertFalse(self.packet.stat().st_mode & 0o077)
        self.assertNotIn(b"PRIVATE KEY", self.packet.read_bytes())
        self.assertNotIn(str(self.root).encode(), self.packet.read_bytes())
        self.assertEqual(list(self.outbox.iterdir()), [self.packet])
        self.packet.write_bytes(b"x" * (transfer.MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "size"):
            self.receive()
        self.packet.unlink()
        self.packet.symlink_to(self.source)
        with self.assertRaises(ValueError):
            self.receive()

    def test_clock_and_exclusive_destination(self):
        self.publish()
        self.now -= timedelta(seconds=1)
        with self.assertRaisesRegex(ValueError, "clock"):
            self.receive()
        self.now += timedelta(seconds=1)
        fd = os.open(self.destination, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.receive()
        finally:
            os.close(fd)
        self.assertFalse(self.received.exists())

    def test_real_https_transfer_and_certificate_and_redirect_checks(self):
        self.publish()
        tls = self.root / "tls"
        mirror_tls.initialize(tls)
        packet = self.packet

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/report")
                    self.end_headers()
                    return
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
        origin = f"https://127.0.0.1:{server.server_port}"
        ca = tls / "ca.pem"
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.receive(url=origin + "/report")
        with self.assertRaisesRegex(ValueError, "download"):
            self.receive(url=origin + "/redirect", ca_file=ca)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            self.receive(url="http://127.0.0.1/report")
        self.assertFalse(self.received.exists())
        self.assertEqual(self.receive(url=origin + "/report", ca_file=ca)["status"], "received")
        self.assertFalse(self.health())

    def test_cli_and_periodic_publish(self):
        argv = [transfer.__file__, "publish", "--status-dir", str(self.status), "--key-dir", str(self.keys),
                "--outbox", str(self.outbox), "--every-minutes", "2"]
        output = io.StringIO()

        def advance(seconds):
            self.now += timedelta(seconds=seconds)
            if len(output.getvalue().splitlines()) == 2:
                raise KeyboardInterrupt

        with patch.object(sys, "argv", argv), patch.object(transfer, "utcnow", lambda: self.now), \
                patch.object(transfer.time, "sleep", advance), redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            transfer.main()
        self.assertEqual([json.loads(line)["status"] for line in output.getvalue().splitlines()],
                         ["published", "published"])
        args = [sys.executable, transfer.__file__, "receive", "--inbox", self.outbox, "--records", self.records,
                "--destination", self.destination, "--public-key", self.pin]
        self.assertEqual(json.loads(subprocess.check_output(args, timeout=10))["status"], "received")
        self.assertFalse(self.received.stat().st_mode & 0o077)
        bad = subprocess.run([*args[:-1], "0" * 64], capture_output=True, text=True, timeout=10)
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(json.loads(bad.stdout)["reason"], "status signature mismatch")
        self.assertNotIn(str(self.root), bad.stdout + bad.stderr)
