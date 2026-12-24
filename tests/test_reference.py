"""Build both development mirrors and verify their loopback channel servers."""
from contextlib import chdir
import json
import select
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
import reference
import release
import repo


class ReferenceTest(unittest.TestCase):
    def test_build_and_serve_distinct_channels(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "build/reference"
            with chdir(work):
                report = reference.create(Path("build/reference"))
            self.assertEqual(report, root.resolve() / "verification.json")
            result = json.loads(report.read_bytes())
            self.assertEqual(result["profile"]["packages"], 3)
            self.assertEqual(result["system"]["packages"], 2)
            self.assertNotEqual(result["profile"]["publisher_sha256"], result["system"]["publisher_sha256"])
            self.assertNotEqual(result["profile"]["pinned_root_sha256"], result["system"]["pinned_root_sha256"])
            self.assertEqual(root.stat().st_mode & 0o077, 0)
            previous = (root / "profile/private/publisher.pub").read_bytes()
            with self.assertRaises(FileExistsError):
                reference.create(root)
            self.assertEqual((root / "profile/private/publisher.pub").read_bytes(), previous)
            self.assertEqual((root / "client/system/srvpkg-system.conf").read_text().splitlines()[:2],
                             ["https://10.0.2.2:9443", "1"])
            for scope in ["system", "profile"]:
                with self.subTest(scope=scope):
                    pins = root / "client" / scope
                    names = {"ca.pem", "publisher.hex", "root.json"}
                    if scope == "system":
                        names.update({"srvpkg-system.pub", "srvpkg-system.conf"})
                    self.assertEqual({p.name for p in pins.iterdir()}, names)
                    self.assertEqual(set(result[scope]["client_files"]), names)
                    for p in pins.iterdir():
                        self.assertNotIn(b"PRIVATE KEY", p.read_bytes())
                    base = root / scope
                    # Publishing a newer generation must not bypass promotion.
                    archives = [repo.hello(base, 2)]
                    if scope == "profile":
                        archives.append(repo.build_app(base, "postcard", 2, hello_revision=2))
                    repo.publish(base, archives, strict=True)
                    cmd = [sys.executable, repo.HERE / "repo.py", "--base", base,
                           "serve", "--https", "--port", "0", "--channel", "development"]
                    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as process:
                        try:
                            self.assertTrue(select.select([process.stdout], [], [], 30)[0],
                                            "timed out waiting for the HTTPS channel")
                            origin = process.stdout.readline().strip().removeprefix("Serving ")
                            self.assertTrue(origin.startswith("https://127.0.0.1:"))
                            check = audit.audit(origin, pins / "root.json", pins / "publisher.hex",
                                                scope=scope, ca=pins / "ca.pem")
                            self.assertEqual(check["generation"], 1)
                            self.assertEqual(check["timestamp_sha256"], result[scope]["timestamp_sha256"])
                            if scope == "profile":
                                # The same server follows promotion without a restart.
                                release.release(base, base / "releases", "stage")
                                release.release(base, base / "releases", "promote", 2, "development")
                                newer = audit.audit(origin, pins / "root.json", pins / "publisher.hex",
                                                    minimum_generation=2, ca=pins / "ca.pem")
                                self.assertEqual(newer["generation"], 2)
                        finally:
                            process.terminate()
                            process.wait(timeout=10)

    def test_missing_or_unmanaged_channel(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            store = base / "releases"
            store.mkdir()
            for link in [False, True]:
                if link:
                    (store / "development").symlink_to("../private")
                result = subprocess.run([sys.executable, repo.HERE / "repo.py", "--base", base,
                                         "serve", "--port", "0", "--channel", "development"],
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"Serving ", result.stdout)
