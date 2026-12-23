"""Run the native system installer against disposable administrative roots."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import mirror_tls
import repo


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class LiveFixture(unittest.TestCase):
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
        if hasattr(self, "ca"):
            env["SSL_CERT_FILE"] = str(self.ca)
        if interrupt:
            env["SRVPKG_TEST_INTERRUPT"] = "1" if interrupt is True else interrupt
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


class LiveTest(LiveFixture):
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

    def test_power_loss_before_publication(self):
        self.client("install", self.first)
        second = repo.hello(self.base, 2)
        store = self.volume / "var/srvpkg"
        original = (store / "active").read_bytes()
        for phase in ("pending", "withdrawn", "payload", "applied"):
            with self.subTest(phase=phase):
                self.client("install", second, interrupt=phase)
                self.assertIn("recover", self.client("clean", ok=False))
                self.client("recover", interrupt="restored")
                self.client("recover")
                self.assertEqual((store / "active").read_bytes(), original)
                self.assertIn("revision 1", self.version.read_text())
                self.assertIn("generation 1.", self.client("check"))
                self.assertIn("No pending", self.client("recover"))

    def test_power_loss_catalog_reconstruction(self):
        store = self.volume / "var/srvpkg"
        active = store / "active"
        self.client("install", self.first, interrupt=True)
        active.write_bytes(b"partial")
        active.chmod(0o660)
        self.client("recover", ok=False)
        self.assertEqual(active.read_bytes(), b"partial")
        active.chmod(0o600)
        self.client("recover")
        self.assertFalse(active.exists())
        self.assertFalse(self.version.exists())
        self.client("install", self.first)
        second = repo.hello(self.base, 2)
        original = active.read_bytes()
        for damage in (None, original[:10], original[:-65], original[:-3] + b"bad"):
            self.client("install", second, interrupt=True)
            if damage is None:
                active.unlink()
            else:
                active.write_bytes(damage)
            self.client("recover", interrupt="restored")
            self.assertEqual(active.read_bytes(), original)
            self.client("recover")
            self.assertIn("1.0.0-1", self.client("check"))
        active.write_bytes(original[:-65])
        self.client("recover", ok=False)
        self.client("check", ok=False)

    def test_power_loss_after_commit(self):
        self.client("install", self.first)
        self.client("install", repo.hello(self.base, 2), interrupt="active")
        self.assertIn("recover", self.client("rollback", ok=False))
        actual = self.version.read_bytes()
        self.version.write_bytes(b"local edit")
        self.client("recover", ok=False)
        self.assertEqual(self.version.read_bytes(), b"local edit")
        self.version.write_bytes(actual)
        self.assertIn("Verified committed", self.client("recover"))
        self.assertIn("generation 2.", self.client("check"))
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("downgrade", self.client("install", self.first, ok=False))
        self.client("rollback")
        self.assertIn("1.0.0-1", self.client("check"))

    def test_power_loss_conflicting_records(self):
        store = self.volume / "var/srvpkg"
        self.client("install", self.first)
        stale = (store / "active").read_bytes()
        self.client("install", repo.hello(self.base, 2))
        self.client("remove", "example.system-hello", interrupt=True)
        journal = store / "pending"
        saved = journal.read_bytes()
        for damage in (saved[:-1], saved[:12] + b"X" + saved[13:]):
            journal.write_bytes(damage)
            self.client("recover", ok=False)
            self.assertFalse(self.version.exists())
        journal.write_bytes(saved)
        (store / "active").write_bytes(stale)
        self.assertIn("conflict", self.client("recover", ok=False))
        self.assertTrue(journal.exists())
        self.assertFalse(self.version.exists())

    def test_legacy_pending_upgrade(self):
        self.client("install", self.first)
        second = repo.hello(self.base, 2)
        self.client("install", second, interrupt=True)
        store = self.volume / "var/srvpkg"
        size = (store / "active").stat().st_size - 65
        for name in ("active", "pending"):
            path = store / name
            path.write_bytes((0x53504b31).to_bytes(4, "little") + path.read_bytes()[4:size])
        self.client("recover")
        self.assertIn("1.0.0-1", self.client("check"))
        self.client("install", second)
        self.assertEqual((store / "active").stat().st_size, size + 65)
        self.assertIn("1.0.0-2", self.client("check"))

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

    def test_shared_directory_recovery(self):
        dep = self.data_package("example.core", "share/sample/core")
        pin = dict(id="example.core", version="1.0.0", revision=2)
        parent = self.data_package("example.manual", "share/sample/manual", [pin])
        self.client("install", dep, parent)
        changed = self.data_package("example.manual", "share/sample/manual", [pin], revision=3)
        self.client("install", changed, interrupt="pending")
        directory = self.volume / "share/sample"
        stage = directory / ".srvpkg-live.tmp"
        stage.write_bytes(b"incomplete")
        (directory / "notes").write_text("local")
        self.client("recover")
        self.assertFalse(stage.exists())
        self.assertEqual((directory / "notes").read_text(), "local")
        self.assertIn("example.manual 1.0.0-2", self.client("check"))
        self.client("install", changed, interrupt="pending")
        stage.symlink_to(directory / "notes")
        self.client("recover", ok=False)
        self.assertTrue(stage.is_symlink())
        self.assertEqual((directory / "notes").read_text(), "local")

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

    def mirror(self, *archives):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        self.ca = tls / "ca.pem"
        repo.publish(self.base, list(archives or (self.first,)))
        handler = partial(Quiet, directory=str(self.base / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        server.socket = mirror_tls.context(tls).wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.origin = f"https://127.0.0.1:{server.server_port}"
        self.policy = self.key.with_name("srvpkg-system.conf")
        self.provision()

    def provision(self):
        shutil.copyfile(repo.system_config(self.base, self.origin), self.policy)
        self.policy.chmod(0o644)

    def test_remote_system_upgrade(self):
        self.mirror()
        self.assertIn("update first", self.client("search", ok=False))
        self.assertIn("generation 1", self.client("update"))
        self.assertIn("example.system-hello", self.client("search", "Hello"))
        self.client("plan", "--repo", "example.system-hello")
        self.assertFalse(self.version.exists())
        self.client("install", "--repo", "example.system-hello")
        self.assertIn("revision 1", self.version.read_text())
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.client("update")
        self.assertIn("Replace", self.client("upgrade", "--plan"))
        self.assertIn("revision 1", self.version.read_text())
        self.client("upgrade")
        self.assertIn("revision 2", self.version.read_text())
        self.client("rollback")
        self.assertIn("revision 1", self.version.read_text())

    def test_remote_system_scope_and_integrity(self):
        self.mirror()
        with self.assertRaises(ValueError):
            repo.system_config(self.base, "http://127.0.0.1")
        other = self.base / "other"
        mirror_tls.initialize(other)
        ca, self.ca = self.ca, other / "ca.pem"
        self.client("update", ok=False)
        self.ca = ca
        self.client("update")
        self.client("install", "--repo", "example.no-such-id", ok=False)
        package, = (self.base / "public/pool").glob("*.srvpkg")
        original = package.read_bytes()
        package.write_bytes(original[:-1] + b"X")
        self.assertIn("hash mismatch", self.client("install", "--repo", "example.system-hello", ok=False))
        package.write_bytes(original)
        self.key.write_text("00" * 32)
        self.client("install", "--repo", "example.system-hello", ok=False)
        self.assertFalse(self.version.exists())

    def test_remote_system_retained_floor_and_root_chain(self):
        self.mirror()
        metadata = self.base / "public/metadata"
        saved = {name: (metadata / name).read_bytes() for name in ("timestamp.json", "snapshot.json", "targets.json")}
        self.client("update")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.client("update")
        for name, data in saved.items():
            (metadata / name).write_bytes(data)
        self.assertIn("rollback", self.client("update", ok=False))
        self.assertIn("1.0.0-2", self.client("search"))
        repo.publish(self.base, [], rotate=True)
        timestamp = metadata / "timestamp.json"
        new = timestamp.read_bytes()
        timestamp.unlink()
        self.client("rotate-root", "2", ok=False)
        self.client("search", ok=False)
        self.client("install", "--repo", "example.system-hello", ok=False)
        timestamp.write_bytes(new)
        self.assertIn("root 2", self.client("update"))
        self.client("install", "--repo", "example.system-hello")
        (self.volume / "var/srvpkg/repository/2.root.json").write_bytes(b"damaged")
        self.client("update", ok=False)
        self.client("search", ok=False)
        self.assertIn("1.0.0-2", self.client("check"))

    def test_remote_dependency_recovery_offline(self):
        dep = self.data_package("example.core", "share/sample/core")
        pin = dict(id="example.core", version="1.0.0", revision=2)
        parent = self.data_package("example.manual", "share/sample/manual", [pin])
        self.mirror(parent, dep)
        self.client("update")
        self.client("install", "--repo", "example.manual", interrupt="payload")
        self.policy.unlink()
        self.client("recover", interrupt="withdrawn")
        self.client("recover")
        self.assertIn("generation 0.", self.client("check"))
        for name in ("core", "manual"):
            self.assertFalse((self.volume / "share/sample" / name).exists())
        self.provision()
        self.client("install", "--repo", "example.manual", interrupt="active")
        self.policy.unlink()
        self.client("recover")
        checked = self.client("check")
        for name in ("core", "manual"):
            self.assertIn(f"example.{name} 1.0.0-2", checked)
        self.client("rollback", interrupt="applied")
        self.client("recover")
        self.assertEqual(self.client("check"), checked)
        self.client("rollback", interrupt="active")
        self.client("recover")
        self.assertNotIn("example.", self.client("check"))

    def test_remote_system_dependencies(self):
        dep = self.data_package("example.core", "share/sample/core")
        pin = dict(id="example.core", version="1.0.0", revision=1, before_version="1.0.0", before_revision=4)
        parent = self.data_package("example.manual", "share/sample/manual", [pin])
        self.mirror(parent, dep)
        self.client("update")
        plan = self.client("plan", "--repo", "example.manual")
        self.assertIn("Install example.core", plan)
        self.assertIn("Install example.manual", plan)
        self.client("install", "--repo", "example.manual")
        self.assertIn("example.core", self.client("check"))
        self.client("rollback")
        self.assertNotIn("example.core", self.client("list"))

    def test_delegation_blocked_for_live_system(self):
        self.mirror()
        self.client("update")
        state = self.base / "private"
        repo.generate_key(state, "extras")
        entry = repo.read_catalog(state)["packages"]["example.system-hello"]
        target = repo.TargetFile.from_dict(entry["info"], entry["path"])
        documents = repo.sign_metadata(state, 2, {target.path: target}, None, ["example.system-hello"])
        for role, data in documents:
            (self.base / "public/metadata" / f"{role}.json").write_bytes(data)
        self.assertIn("snapshot", self.client("update", ok=False))
        self.assertIn("example.system-hello", self.client("search", "Hello"))
        self.assertFalse(self.version.exists())

    def test_remote_system_policy_floor_and_scope(self):
        self.mirror()
        metadata = self.base / "public/metadata"
        saved = {name: (metadata / name).read_bytes() for name in ("timestamp.json", "snapshot.json", "targets.json")}
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.provision()
        for name, data in saved.items():
            (metadata / name).write_bytes(data)
        self.assertIn("rollback", self.client("update", ok=False))
        self.client("search", ok=False)

        # Even valid signatures under the provisioned role keys cannot turn
        # a profile catalog into a source of administrative packages.
        state = self.base / "private"
        entry = repo.read_catalog(state)["packages"]["example.system-hello"]
        target = repo.TargetFile.from_dict(entry["info"], entry["path"])
        del target.custom["scope"]
        for role, data in repo.sign_metadata(state, 3, {target.path: target}, None):
            (metadata / f"{role}.json").write_bytes(data)
        self.assertIn("targets", self.client("update", ok=False))
        self.client("search", ok=False)
        self.assertFalse(self.version.exists())

    def test_remote_system_boot_after_rotation(self):
        self.mirror()
        repo.publish(self.base, [], rotate=True)
        self.provision()
        self.assertIn("root 2", self.client("update"))
        self.assertIn("example.system-hello", self.client("search"))
        self.policy.chmod(0o666)
        self.client("update", ok=False)
        self.policy.chmod(0o644)
        self.policy.write_text(self.policy.read_text().replace("https://", "http://"))
        self.client("search", ok=False)
        self.client("install", "--repo", "example.system-hello", ok=False)
        self.assertFalse(self.version.exists())
