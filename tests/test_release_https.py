"""Audit one disposable HTTPS origin with signed delegated metadata."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from tuf.api.exceptions import DownloadError

import audit
import mirror_tls
import repo


class HttpsAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        base = Path(tmp.name)
        cls.state = base / "private"
        repo.initialize(base)
        repo.publish(base, [repo.hello(base, 1)], delegate=["example.hello"])
        repo.publish(base, [], rotate=True)
        cls.root = cls.state / "root.json"
        cls.key = cls.state / "publisher.hex"
        public = base / "public"
        cls.files = {"/" + str(p.relative_to(public)): p.read_bytes()
                     for p in public.rglob("*") if p.is_file()}
        cls.archive, = (name for name in cls.files if name.startswith("/pool/"))
        cls.tls = base / "tls"
        mirror_tls.initialize(cls.tls)
        cls.ca = cls.tls / "ca.pem"

    def setUp(self):
        self.requests = []
        self.responses = self.files.copy()
        self.stopped = threading.Event()
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                test.requests.append(self.path)
                data = test.responses.get(self.path)
                if callable(data):
                    data = data()
                if data is None:
                    self.send_error(404)
                    return
                if data == "redirect":
                    self.send_response(302)
                    self.send_header("Location", test.origin + "/redirected")
                    self.end_headers()
                    return
                if data == "stall":
                    test.stopped.wait(5)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = mirror_tls.context(self.tls).wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(self.stopped.set)
        self.origin = f"https://127.0.0.1:{server.server_port}"

    def command(self, *args, status=0):
        result = subprocess.run([sys.executable, repo.HERE / "audit.py", self.origin, "--root", self.root,
                                 "--publisher", self.key, "--ca", self.ca, "--json", *args],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["ok"], status == 0)
        return report

    def test_trusted_https_rotation_and_delegation(self):
        report = self.command("--min-generation", "2", "--min-hours", "1")
        self.assertEqual(report["origin"], self.origin)
        self.assertEqual(report["root_version"], 2)
        self.assertTrue(report["delegated"])
        self.assertEqual(self.requests[-2:], [self.archive, "/metadata/timestamp.json"])
        self.assertEqual(self.requests.count("/metadata/timestamp.json"), 2)
        self.assertTrue(all(name.startswith("/metadata/") for name in self.requests[:-2]))

    def test_system_mirror_without_delegation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo.initialize(base, system=True)
            repo.publish(base, [repo.hello(base, 1)])
            public = base / "public"
            self.responses = {"/" + str(p.relative_to(public)): p.read_bytes()
                              for p in public.rglob("*") if p.is_file()}
            self.root = base / "private/root.json"
            self.key = base / "private/publisher.pub"
            self.assertIn("scope", self.command(status=1)["error"])
            self.assertFalse(any(name.startswith("/pool/") for name in self.requests))
            result = self.command("--scope", "system")
            self.assertEqual(result["root_version"], 1)
            self.assertFalse(result["delegated"])

    def test_requires_verified_https_origin(self):
        with patch.object(audit, "MirrorFetcher", side_effect=AssertionError("unexpected connection")):
            for url in (self.origin.replace("https:", "http:"), self.origin + "/path",
                        self.origin + "?q=1", self.origin + "#fragment",
                        self.origin.replace("://", "://user@")):
                with self.subTest(url=url), self.assertRaisesRegex(ValueError, "HTTPS origin"):
                    audit.audit(url, self.root, self.key)
        with self.assertRaises(DownloadError):
            audit.audit(self.origin, self.root, self.key)
        self.assertFalse(self.requests)

    def test_bad_metadata_never_fetches_archives(self):
        self.command("--min-generation", "3", status=1)
        self.command("--min-hours", "25", status=1)
        for name, data in (("1.root", b"x" * 4097), ("snapshot", None), ("targets", "redirect"),
                           ("extras", b"invalid"), ("timestamp", b"x" * 2049)):
            with self.subTest(name=name):
                self.responses = self.files.copy()
                self.responses[f"/metadata/{name}.json"] = data
                self.command(status=1)
        self.assertTrue(all(name.startswith("/metadata/") for name in self.requests))

    def test_only_content_addressed_download_paths(self):
        name = "pool/unexpected.srvpkg"
        target = repo.TargetFile.from_data(name, self.files[self.archive], ["sha256"])
        target.unrecognized_fields["custom"] = {"id": "example.hello"}
        for role, data in repo.sign_metadata(self.state / "roles-2", 2, {name: target}, None,
                                               delegated=["example.hello"]):
            self.responses[f"/metadata/{role}.json"] = data
        self.assertIn("content-addressed", self.command(status=1)["error"])
        self.assertTrue(all(name.startswith("/metadata/") for name in self.requests))

    def test_archive_bounds_and_timestamp_change(self):
        data = self.files[self.archive]
        for candidate in (data[:-1], data + b"extra", b"X" + data[1:], "redirect"):
            with self.subTest(size=len(candidate)):
                self.responses[self.archive] = candidate
                with self.assertRaises((ValueError, DownloadError)):
                    audit.audit(self.origin, self.root, self.key, ca=self.ca)
        self.assertNotIn("/redirected", self.requests)
        self.responses[self.archive] = data
        self.requests.clear()
        path = "/metadata/timestamp.json"
        self.responses[path] = lambda: self.files[path] if self.requests.count(path) == 1 else b"changed"
        self.assertIn("changed during audit", self.command(status=1)["error"])

    def test_deadline_caps_stalled_response(self):
        self.responses["/metadata/1.root.json"] = "stall"
        self.assertIn("deadline", self.command("--timeout", "1", status=1)["error"])
        self.assertEqual(self.requests, ["/metadata/1.root.json"])
