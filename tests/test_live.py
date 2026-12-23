"""Run the native system installer against disposable administrative roots."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import repo


class LiveTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        repo.initialize(self.base, system=True)
        self.root = self.base / "guest"
        self.volume = self.root / "fat"
        self.volume.mkdir(parents=True)
        self.root.chmod(0o755)
        self.volume.chmod(0o755)
        self.key = self.root / "etc/srvpkg-system.pub"
        self.key.parent.mkdir()
        self.key.parent.chmod(0o755)
        shutil.copyfile(self.base / "private/publisher.hex", self.key)
        self.key.chmod(0o644)
        self.version = self.volume / "share/system-hello/version"
        self.first = repo.hello(self.base, 1)

    def client(self, *args, ok=True, interrupt=False):
        env = dict(os.environ, SRVPKG_SYSTEM_ROOT=str(self.root))
        if interrupt:
            env["SRVPKG_TEST_INTERRUPT"] = "1"
        result = subprocess.run([repo.OS / "build/tools/srvpkg-host", "system", *args],
                                capture_output=True, text=True, env=env)
        output = result.stdout + result.stderr
        if interrupt:
            self.assertEqual(result.returncode, 86, output)
        elif ok:
            self.assertEqual(result.returncode, 0, output)
        else:
            self.assertGreater(result.returncode, 0, output)
        return output

    def test_live_install_upgrade_rollback_remove(self):
        self.assertIn("Verified example.system-hello", self.client("verify", self.first))
        self.assertIn("Install example.system-hello", self.client("plan", self.first))
        self.assertFalse(self.version.exists())
        self.assertIn("generation 1.", self.client("install", self.first))
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("No live system changes", self.client("install", self.first))
        second = repo.hello(self.base, 2)
        self.client("install", second)
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("downgrade", self.client("install", self.first, ok=False))
        self.assertIn("1.0.0-2", self.client("check"))
        self.client("rollback")
        self.assertIn("revision 1", self.version.read_text())
        self.client("install", second)
        self.client("remove", "example.system-hello")
        self.assertFalse(self.version.exists())
        self.assertFalse((self.volume / "apps/SystemHello.app").exists())
        self.client("install", self.first, ok=False)
        self.client("rollback")
        self.assertIn("1.0.0-2", self.client("list"))

    def test_live_recovery(self):
        self.client("install", self.first, interrupt=True)
        self.assertIn("recover", self.client("list", ok=False))
        self.client("recover")
        self.assertFalse(self.version.exists())
        self.client("install", self.first)
        self.client("install", repo.hello(self.base, 2), interrupt=True)
        self.assertIn("revision 2", self.version.read_text())
        self.client("remove", "example.system-hello", ok=False)
        self.client("recover")
        self.assertIn("revision 1", self.version.read_text())
        self.client("remove", "example.system-hello", interrupt=True)
        self.client("recover")
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("generation 1.", self.client("check"))

    def test_live_recovery_rejects_unexpected_files(self):
        self.client("install", self.first)
        self.client("install", repo.hello(self.base, 2), interrupt=True)
        expected = self.version.read_bytes()
        self.version.write_bytes(b"outside the transaction")
        self.client("recover", ok=False)
        self.assertEqual(self.version.read_bytes(), b"outside the transaction")
        self.client("clean", ok=False)
        self.version.write_bytes(expected)
        self.client("recover")
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("Removed 1", self.client("clean"))
        store = self.volume / "var/srvpkg"
        archive, = [f for f in store.iterdir() if len(f.name) == 64]
        archive.write_bytes(b"damaged")
        self.client("check", ok=False)
        self.client("remove", "example.system-hello", ok=False)
        self.assertIn("revision 1", self.version.read_text())

    def test_live_busy_bundle(self):
        self.client("install", self.first)
        bundle = self.volume / "apps/SystemHello.app"
        sleeper = bundle / "Contents/bin/sleep"
        shutil.copy("/bin/sleep", sleeper)
        with subprocess.Popen([sleeper, "60"]) as process:
            try:
                self.assertIn("Close running", self.client("remove", "example.system-hello", ok=False))
            finally:
                process.terminate()
        sleeper.unlink()
        self.client("remove", "example.system-hello")

    def test_live_trust(self):
        key = self.key.read_bytes()
        self.key.unlink()
        self.client("verify", self.first, ok=False)
        self.key.write_bytes(b"00" * 32)
        self.key.chmod(0o644)
        self.client("install", self.first, ok=False)
        self.key.write_bytes(key)
        self.key.chmod(0o644)
        with mock.patch.object(repo, "read_catalog", return_value={}):
            profile = repo.hello(self.base, 2)
        self.assertIn("Expected a system package", self.client("install", profile, ok=False))
        raw = bytearray(self.first.read_bytes())
        raw[len(raw) // 2] ^= 1
        self.first.write_bytes(raw)
        self.client("install", self.first, ok=False)
        self.assertFalse(self.version.exists())

    def test_live_preserve_unowned_and_modified(self):
        self.version.parent.mkdir(parents=True)
        self.version.parent.parent.chmod(0o755)
        self.version.parent.chmod(0o755)
        self.version.write_text("stock")
        self.client("install", self.first, ok=False)
        self.assertEqual(self.version.read_text(), "stock")
        self.version.unlink()
        (self.volume / "apps").symlink_to(self.base)
        self.client("install", self.first, ok=False)
        (self.volume / "apps").unlink()
        self.client("install", self.first)
        self.version.write_text("changed")
        self.client("check", ok=False)
        self.client("remove", "example.system-hello", ok=False)
        self.client("install", repo.hello(self.base, 2), ok=False)
        self.assertEqual(self.version.read_text(), "changed")

    def data_package(self, name, path, requires=(), revision=2):
        directory = self.base / f"{name}-{revision}"
        dest = directory / "payload" / path
        dest.parent.mkdir(parents=True)
        dest.write_text(name)
        recipe = json.loads((repo.HERE / "packages/hello/recipe.json").read_text())
        recipe.update(id=name, scope="system", applications=[], requires=list(requires), revision=revision)
        meta = directory / "recipe.json"
        meta.write_text(json.dumps(recipe))
        package = directory / "data.srvpkg"
        repo.package_tool("pack", meta, directory / "payload", "-o", package,
                          "--sign-key", self.base / "private/publisher.pem")
        return package

    def test_live_graph(self):
        dep = self.data_package("example.core", "share/sample/core")
        pin = dict(id="example.core", version="1.0.0", revision=1, before_version="1.0.0", before_revision=4)
        parent = self.data_package("example.manual", "share/sample/manual", [pin])
        self.assertIn("Unsatisfied", self.client("install", parent, ok=False))
        self.client("install", parent, dep)
        self.client("remove", "example.core", ok=False)
        self.client("install", self.data_package("example.core", "share/sample/core", revision=4), ok=False)
        duplicate = self.data_package("example.duplicate", "share/sample/CORE")
        self.assertIn("ownership conflict", self.client("install", duplicate, ok=False))
        self.client("remove", "example.manual", "example.core")
        self.client("rollback")
        self.assertIn("example.core", self.client("check"))
