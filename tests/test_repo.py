"""Cross-check the static mirror with python-tuf and the real srvpkg client."""
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest

from tuf.ngclient import Updater

import repo


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="srvr-repo-")
        self.addCleanup(tmp.cleanup)
        self.base = base = Path(tmp.name)
        self.public = base / "public"
        self.metadata = self.public / "metadata"
        self.root = base / "private/root.json"
        repo.initialize(base)
        self.first = repo.hello(base, 1)
        repo.publish(base, [self.first])
        handler = partial(QuietHandler, directory=str(self.public))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"
        home = base / "home"
        home.mkdir()
        self.env = {**os.environ, "HOME": str(home), "SRVROS_DESKTOP_HOME": str(home),
                    "SRVROS_PROFILE_ID": "12345678-1234-4234-8234-123456789abc",
                    "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
                    "XDG_CACHE_HOME": str(home / ".cache")}

    def cli(self, *args, error=None):
        result = subprocess.run([repo.OS / "build/tools/srvpkg-host", *args], env=self.env,
                                capture_output=True, text=True, timeout=20)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def trust(self):
        self.cli("trust", self.base / "private/publisher.hex", "Local publisher")

    def fixture(self, name, dependencies):
        """Sign a minimal package with an arbitrary exact dependency list."""
        folder = self.base / name
        bundle = folder / "payload/apps/Test.app/Contents"
        (bundle / "bin").mkdir(parents=True)
        shutil.copyfile(repo.OS / "build/examples/hello-bundle/hello.elf", bundle / "bin/hello")
        (bundle / "bin/hello").chmod(0o755)
        app = json.loads((repo.OS / "examples/hello-bundle/manifest.json").read_text())
        app["id"] = "example." + name
        (bundle / "manifest.json").write_text(json.dumps(app))
        recipe = json.loads((repo.HERE / "packages/hello/recipe.json").read_text())
        recipe.update(id=app["id"], applications=[{"id": app["id"], "path": "apps/Test.app"}],
                      requires=[{"id": "example." + dep, "version": "1.0.0", "revision": rev}
                                for dep, rev in dependencies])
        (folder / "recipe.json").write_text(json.dumps(recipe))
        out = folder / "test.srvpkg"
        repo.package_tool("pack", folder / "recipe.json", folder / "payload", "-o", out,
                          "--sign-key", self.base / "private/publisher.pem")
        return out

    def test_postcard_plan_and_active_dependency(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        source = self.cli("source")
        self.assertIn(self.origin, source)
        self.assertIn(hashlib.sha256(self.root.read_bytes()).hexdigest(), source)
        self.assertIn("Packages: 2", source)
        self.assertEqual(self.cli("plan", "example.postcard").splitlines(),
                         ["Install example.hello 1.0.0-1", "Install example.postcard 1.0.0-1"])
        self.assertIn("No installed", self.cli("list"))
        self.cli("install", "--repo", "example.postcard")
        self.cli("remove", "example.hello", error="dependency")
        self.cli("remove", "example.postcard")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.cli("update")
        self.assertIn("Keep example.hello 1.0.0-1", self.cli("install", "--repo", "example.postcard"))
        self.cli("install", "--repo", "example.hello", error="dependency")
        self.assertIn("1.0.0-1", self.cli("list"))

    def test_shared_transitive_dependency(self):
        repo.publish(self.base, [self.fixture("left", [("hello", 1)]),
                                 self.fixture("right", [("hello", 1)]),
                                 self.fixture("both", [("left", 1), ("right", 1)])])
        self.cli("update", self.origin, self.root)
        self.trust()
        result = self.cli("install", "--repo", "example.both")
        self.assertEqual([line.split()[1] for line in result.splitlines()],
                         ["example.hello", "example.left", "example.right", "example.both"])

    def test_failed_plans_activate_nothing(self):
        repo.publish(self.base, [self.fixture("one", [("two", 1)]), self.fixture("two", [("one", 1)]),
                                 self.fixture("absent", [("hello", 1), ("missing", 1)]),
                                 self.fixture("wrong", [("hello", 2)]),
                                 self.fixture("conflict", [("hello", 1), ("wrong", 1)])])
        self.cli("update", self.origin, self.root)
        self.trust()
        for name, reason in [("one", "cycle"), ("absent", "unavailable"), ("wrong", "unavailable"),
                             ("conflict", "Conflicting")]:
            with self.subTest(name=name):
                self.cli("install", "--repo", "example." + name, error=reason)
                self.assertIn("No installed", self.cli("list"))

    def test_damaged_dependency_activates_nothing(self):
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 1)])
        self.cli("update", self.origin, self.root)
        self.trust()
        digest = hashlib.sha256(self.first.read_bytes()).hexdigest()
        archive = self.public / "pool" / (digest + ".srvpkg")
        archive.write_bytes(archive.read_bytes()[:-1] + b"x")
        self.cli("install", "--repo", "example.postcard", error="hash mismatch")
        self.assertIn("No installed", self.cli("list"))

    def test_reference_client(self):
        cache = self.base / "tuf"
        cache.mkdir()
        client = Updater(str(cache), self.origin + "/metadata/", target_base_url=self.origin + "/",
                         bootstrap=self.root.read_bytes())
        client.refresh()
        path = next((self.public / "pool").glob("*.srvpkg")).relative_to(self.public).as_posix()
        target = client.get_targetinfo(path)
        self.assertEqual(target.custom["id"], "example.hello")
        out = self.base / "download"
        client.download_target(target, str(out))
        self.assertEqual(out.read_bytes(), self.first.read_bytes())

    def test_install_upgrade_rollback(self):
        self.cli("update", self.origin, self.root)
        self.assertIn("example.hello", self.cli("search", "HELLO"))
        self.cli("install", "--repo", "example.hello", error="trusted publisher")
        self.trust()
        file = self.base / "hello.srvpkg"
        self.cli("download", "example.hello", file)
        self.assertEqual(file.read_bytes(), self.first.read_bytes())
        self.cli("download", "example.hello", file, error="new output")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("1.0.0-1", self.cli("list"))
        second = repo.hello(self.base, 2)
        repo.publish(self.base, [second])
        self.cli("update")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("1.0.0-2", self.cli("list"))
        self.cli("rollback", "example.hello")
        self.assertIn("1.0.0-1", self.cli("list"))
        with self.assertRaisesRegex(ValueError, "downgrade"):
            repo.publish(self.base, [self.first])
        self.assertEqual(len(list((self.public / "pool").iterdir())), 2)

    def test_bad_refresh_preserves_catalog(self):
        self.cli("update", self.origin, self.root)
        saved = self.base / "original"
        shutil.copytree(self.metadata, saved)
        repo.publish(self.base, [])
        self.cli("update")
        for name in ("timestamp", "snapshot", "targets"):
            path = self.metadata / (name + ".json")
            original = path.read_bytes()
            offset = original.index(b'"sig":"') + len(b'"sig":"')
            changed = b"1" if original[offset:offset + 1] == b"0" else b"0"
            path.write_bytes(original[:offset] + changed + original[offset + 1:])
            self.cli("update", error="Invalid")
            path.write_bytes(original)
        shutil.copytree(saved, self.metadata, dirs_exist_ok=True)
        self.cli("update", error="rollback")
        repo.publish(self.base, [], datetime.now(timezone.utc) - timedelta(days=2))
        self.cli("update", error="expired")
        self.assertIn("example.hello", self.cli("search", "ello"))
        self.cli("update", "http://127.0.0.1:0", self.root, error="IPv4")
        self.cli("install", "--repo", "example.missing", error="not in repository")

    def test_publisher_verifies_before_indexing(self):
        other = self.base / "other"
        repo.initialize(other)
        wrong_signer = repo.hello(other, 2)
        timestamp = self.metadata / "timestamp.json"
        original = timestamp.read_bytes()
        with self.assertRaises(subprocess.CalledProcessError):
            repo.publish(self.base, [wrong_signer])
        self.assertEqual(timestamp.read_bytes(), original)
        self.assertEqual(len(list((self.public / "pool").iterdir())), 1)
        with self.assertRaises(FileExistsError):
            repo.initialize(self.base)

    def test_tampered_package_and_wrong_root(self):
        other = self.base / "other"
        repo.initialize(other)
        self.cli("update", self.origin, other / "private/root.json", error="timestamp")
        self.cli("update", self.origin, self.root)
        self.cli("update", self.origin, other / "private/root.json", error="pinned root")
        self.trust()
        path = next((self.public / "pool").glob("*.srvpkg"))
        data = path.read_bytes()
        path.write_bytes(data[:-1] + b"x")
        self.cli("install", "--repo", "example.hello", error="hash mismatch")
        path.write_bytes(data[:-100])
        self.cli("install", "--repo", "example.hello", error="Incomplete")
        self.assertIn("No installed", self.cli("list"))
        self.assertFalse(any(self.public.rglob("*.pem")))


if __name__ == "__main__":
    unittest.main()
