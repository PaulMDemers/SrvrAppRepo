"""System publisher, TUF download and offline image generation handoff."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import mirror_tls
import publisher
import publisher_feed as feeds
import repo
import system_install


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class SystemTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.store = self.base / "store"
        repo.initialize(self.base, system=True)
        self.root = self.base / "private/root.json"
        self.key = self.base / "private/publisher.pub"
        self.first = repo.hello(self.base, 1)
        repo.publish(self.base, [self.first])
        handler = partial(Quiet, directory=str(self.base / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.origin = f"http://127.0.0.1:{server.server_port}"

    def install(self):
        return system_install.install(self.origin, self.root, self.key, self.store, ["example.system-hello"])

    def test_system_https_explicit_ca(self):
        tls = self.base / "private/tls"
        other = self.base / "private/other"
        mirror_tls.initialize(tls)
        mirror_tls.initialize(other)
        handler = partial(Quiet, directory=str(self.base / "public"))
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            server.socket = mirror_tls.context(tls).wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
            try:
                args = (f"https://127.0.0.1:{server.server_port}", self.root, self.key,
                        self.store, ["example.system-hello"])
                with self.assertRaises(system_install.DownloadError):
                    system_install.install(*args, ca=other / "ca.pem")
                self.assertFalse((self.store / "system-packages.json").exists())
                self.assertIn("example.system-hello", system_install.install(*args, ca=tls / "ca.pem"))
            finally:
                server.shutdown()

    def test_signed_system_image_refresh(self):
        tls = self.base / "private/tls"
        mirror_tls.initialize(tls)
        handler = partial(Quiet, directory=str(self.base / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        server.socket = mirror_tls.context(tls).wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = f"https://127.0.0.1:{server.server_port}"
        bootstrap = feeds.manage(self.base, origin=url)
        pin = self.base / "bootstrap"
        pin.write_bytes(bootstrap.data)
        args = (url, self.root, pin, self.store, ["example.system-hello"], tls / "ca.pem")
        self.assertIn("1.0.0-1", system_install.install(*args))
        publisher.change(self.base, "rotate")
        publisher.change(self.base, "revoke", release=("example.system-hello", "1.0.0", 1))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.assertIn("1.0.0-2", system_install.install(*args))
        self.assertIn("1.0.0-2", repo.system_tool(self.store, pin, "list"))
        with self.assertRaises(subprocess.CalledProcessError):
            repo.system_tool(self.store, pin, "rollback")
        (self.base / "public" / feeds.NAME).write_bytes(bootstrap.data)
        with self.assertRaisesRegex(ValueError, "rollback"):
            system_install.install(*args)

    def test_system_mirror_and_generation_recovery(self):
        repo.check(self.base)
        repo.export(self.base, self.base / "export")
        self.assertIn("example.system-hello\t1.0.0-1", self.install())
        self.assertIn("System generation 1", self.install())
        repo.publish(self.base, [], rotate=True)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.assertIn("example.system-hello\t1.0.0-2", self.install())
        self.assertIn("example.system-hello\t1.0.0-1", repo.system_tool(self.store, self.key, "rollback"))
        self.assertIn("example.system-hello\t1.0.0-2", self.install())
        self.assertNotIn("example.system-hello", repo.system_tool(self.store, self.key, "remove", "example.system-hello"))

    def data_package(self, name, path, requires=()):
        directory = self.base / name
        dest = directory / "payload" / path
        dest.parent.mkdir(parents=True)
        dest.write_text(name)
        recipe = json.loads((repo.HERE / "packages/hello/recipe.json").read_text())
        recipe.update(id=name, scope="system", applications=[], requires=list(requires), revision=2)
        meta = directory / "recipe.json"
        meta.write_text(json.dumps(recipe))
        package = directory / "data.srvpkg"
        repo.package_tool("pack", meta, directory / "payload", "-o", package,
                          "--sign-key", self.base / "private/publisher.pem")
        return package

    def test_system_dependency_selection_and_ownership(self):
        dep = self.data_package("example.core", "share/sample/core")
        pin = dict(id="example.core", version="1.0.0", revision=1, before_version="1.0.0", before_revision=4)
        parent = self.data_package("example.manual", "share/sample/manual", [pin])
        repo.publish(self.base, [parent, dep])
        result = system_install.install(self.origin, self.root, self.key, self.store, ["example.manual"])
        self.assertIn("example.core\t1.0.0-2", result)
        self.assertIn("example.manual\t1.0.0-2", result)
        self.assertNotIn("example.system-hello", result)
        duplicate = self.data_package("example.duplicate", "share/sample/CORE")
        with self.assertRaisesRegex(ValueError, "ownership conflict"):
            repo.publish(self.base, [duplicate])
        repo.check(self.base)

    def test_system_failed_download_does_not_pin(self):
        with self.assertRaisesRegex(ValueError, "unavailable"):
            system_install.install(self.origin, self.root, self.key, self.store, ["example.missing"])
        self.assertFalse((self.store / "repository/verified").exists())
        self.assertFalse((self.store / "system-packages.json").exists())
        self.assertIn("example.system-hello", self.install())

    def test_system_scope_and_source_are_explicit(self):
        other = self.base / "other"
        repo.initialize(other)
        normal = repo.hello(other, 1)
        with self.assertRaises(subprocess.CalledProcessError):
            repo.publish(self.base, [normal])
        # Use this mirror's own key to sign a profile fixture.
        with mock.patch.object(repo, "read_catalog", return_value={}):
            normal = repo.hello(self.base, 2)
        with self.assertRaisesRegex(ValueError, "unsupported system"):
            repo.publish(self.base, [normal])
        self.install()
        with self.assertRaisesRegex(ValueError, "pinned source"):
            system_install.install(self.origin, other / "private/root.json", self.key,
                                   self.store, ["example.system-hello"])
        with self.assertRaisesRegex(ValueError, "pinned source"):
            system_install.install(self.origin, self.root, other / "private/publisher.pub",
                                   self.store, ["example.system-hello"])
        for value in ("http://mirror.example", "https://example.org/path", "https://a@localhost"):
            with self.assertRaisesRegex(ValueError, "HTTPS origin"):
                system_install.source(value)

    def test_system_tamper_and_unknown_id_preserve_catalog(self):
        self.install()
        catalog = self.store / "system-packages.json"
        old = catalog.read_bytes()
        with self.assertRaisesRegex(ValueError, "unavailable"):
            system_install.install(self.origin, self.root, self.key, self.store, ["example.missing"])
        for path in (self.base / "public/pool").glob("*.srvpkg"):
            path.write_bytes(b"broken")
        with self.assertRaises((system_install.RepositoryError, system_install.DownloadError)):
            self.install()
        self.assertEqual(catalog.read_bytes(), old)
