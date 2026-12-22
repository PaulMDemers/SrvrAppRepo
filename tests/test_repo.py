"""Cross-check the static mirror with python-tuf and the real srvpkg client."""
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

from tuf.ngclient import Updater

import repo
import mirror_tls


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

    def tls_mirror(self, directory, version=None):
        requests = []

        class RecordingHandler(QuietHandler):
            def do_GET(self):
                requests.append(self.path)
                super().do_GET()

        handler = partial(RecordingHandler, directory=str(self.public))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        context = mirror_tls.context(directory)
        if version is not None:
            context.minimum_version = context.maximum_version = version
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}", requests

    def test_https_refresh_and_install(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        ca = tls / "ca.pem"
        self.cli("update", self.origin, self.root)
        self.trust()
        for version, host in [(ssl.TLSVersion.TLSv1_2, "127.0.0.1"), (ssl.TLSVersion.TLSv1_3, "localhost")]:
            with self.subTest(version=version):
                url, requests = self.tls_mirror(tls, version)
                url = url.replace("127.0.0.1", host)
                self.cli("update", url, self.root, ca)
                self.assertEqual(requests, ["/metadata/timestamp.json", "/metadata/snapshot.json",
                                            "/metadata/targets.json"])
                self.assertIn(url, self.cli("source"))
                self.assertIn(hashlib.sha256(ca.read_bytes()).hexdigest(), self.cli("source"))
                self.cli("update", self.origin, self.root, error="downgrade")
                self.cli("update", url, self.root, error="CA certificate")
                out = self.base / ("hello-" + host)
                self.cli("download", "example.hello", out)
                self.assertEqual(out.read_bytes(), self.first.read_bytes())
        ca.unlink()
        self.cli("update")
        self.cli("install", "--repo", "example.hello")
        self.assertIn("example.hello", self.cli("list"))

    def test_https_rejects_untrusted_peers_before_http(self):
        self.cli("update", self.origin, self.root)
        other = self.base / "private/other"
        mirror_tls.initialize(other)
        for case, settings in [("untrusted", {}), ("expired", {"days": -1}),
                               ("name", {"addresses": (), "hostname": "elsewhere.test"})]:
            with self.subTest(case=case):
                directory = self.base / "private" / case
                mirror_tls.initialize(directory, **settings)
                url, requests = self.tls_mirror(directory)
                ca = other / "ca.pem" if case == "untrusted" else directory / "ca.pem"
                self.cli("update", url, self.root, ca, error="TLS handshake")
                self.assertEqual(requests, [])
                self.assertIn(self.origin, self.cli("source"))

    def test_system_ca_refresh_and_rotation(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls)
        system = self.base / "system.pem"
        self.env["SSL_CERT_FILE"] = str(system)
        public = (repo.OS / "initramfs/etc/ssl/certs/ca-certificates.crt").read_bytes()
        ca = (tls / "ca.pem").read_bytes()
        self.cli("update", url, self.root, error="system CA bundle")
        system.write_bytes(public)
        self.cli("update", url, self.root, error="TLS handshake")
        self.assertEqual(requests, [])

        system.write_bytes(public + ca)
        self.cli("update", url, self.root)
        self.assertIn("System CA bundle:", self.cli("source"))
        active = Path(self.env["XDG_CONFIG_HOME"]) / "srvros/repository/active"
        cached = active.read_bytes()
        self.assertNotIn(b"BEGIN CERTIFICATE", cached)
        self.assertTrue(cached.endswith(b"system-ca\n"))
        self.cli("update", self.origin, self.root, error="downgrade")
        self.trust()
        self.cli("plan", "example.hello")
        self.cli("download", "example.hello", self.base / "hello.srvpkg")
        requests.clear()
        system.write_bytes(public)
        self.cli("update", error="TLS handshake")
        self.cli("install", "--repo", "example.hello", error="TLS handshake")
        for bad in [b"invalid", ca + b"\x00", ca + b"PRIVATE KEY", ca * 1500]:
            system.write_bytes(bad)
            self.cli("update", error="system CA bundle")
        system.unlink()
        self.cli("download", "example.hello", self.base / "failed", error="system CA bundle")
        self.assertIn("example.hello", self.cli("search", "Hello"))
        self.assertEqual(requests, [])
        self.assertEqual(cached, active.read_bytes())
        system.write_bytes(public + ca)
        self.cli("update")
        self.cli("install", "--repo", "example.hello")

    def test_explicit_and_system_trust_stay_separate(self):
        tls = self.base / "private/tls"
        other = self.base / "private/other"
        mirror_tls.initialize(tls)
        mirror_tls.initialize(other)
        url, requests = self.tls_mirror(tls)
        self.env["SSL_CERT_FILE"] = str(tls / "ca.pem")
        self.cli("update", url, self.root, other / "ca.pem", error="TLS handshake")
        self.assertEqual(requests, [])
        self.cli("update", url, self.root, tls / "ca.pem")
        self.cli("update", url, self.root, error="--system-ca")
        self.env["SSL_CERT_FILE"] = str(other / "ca.pem")
        self.cli("update", url, self.root, "--system-ca", error="TLS handshake")
        self.assertIn("CA file SHA-256:", self.cli("source"))
        self.cli("update")
        self.env["SSL_CERT_FILE"] = str(tls / "ca.pem")
        self.cli("update", url, self.root, "--system-ca")
        self.assertIn("System CA bundle:", self.cli("source"))
        self.cli("update", url, self.root, tls / "ca.pem")
        self.assertIn("CA file SHA-256:", self.cli("source"))

    def test_https_requires_valid_origin_and_public_ca(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        url, requests = self.tls_mirror(tls)
        self.env["SSL_CERT_FILE"] = str(self.base / "missing")
        self.cli("update", url, self.root, error="system CA bundle")
        self.cli("update", url, self.root, tls / "server-key.pem", error="public PEM")
        self.cli("update", self.origin, self.root, tls / "ca.pem", error="only for HTTPS")
        for bad in (url + "/", url + "?query", url.replace("//", "//name@"),
                    "https://", "https://bad..name:443", "https://localhost:65536"):
            self.cli("update", bad, self.root, tls / "ca.pem", error="without a path")
        self.assertEqual(requests, [])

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
