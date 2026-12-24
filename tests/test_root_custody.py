"""Offline root handoff with disposable, independent signer and publisher directories."""

from datetime import timedelta
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from tuf.ngclient import Updater

import mirror_keys
import release
import repo


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RootCustodyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.base = self.directory / "publisher"
        self.state = self.base / "private"
        self.signer = self.directory / "offline"

    def command(self, base, *args):
        return subprocess.check_output([sys.executable, repo.HERE / "repo.py", "--base", base, *args],
                                       timeout=45, text=True)

    def approval(self, adopt=False):
        request = repo.request_root(self.base)
        return mirror_keys.sign_root(self.signer, request, digest(request), adopt=adopt)

    def init(self, system=False):
        repo.initialize(self.base, system=system, offline=True)
        response = self.approval()
        repo.accept_initial_root(self.base, response, digest(response))

    def rotate(self, response, **extra):
        repo.publish(self.base, [], rotate=True, signed_root=response, root_sha256=digest(response), **extra)

    def test_cli_bootstrap_rotation_and_native_client(self):
        self.command(self.base, "init", "--offline-root")
        request = self.base / "request-1.json"
        response = self.signer / "1.root.json"
        self.command(self.signer, "sign-root", request, "--sha256", digest(request))
        self.command(self.base, "accept-root", response, "--sha256", digest(response))
        repo.publish(self.base, [repo.hello(self.base, 1)])

        handler = partial(QuietHandler, directory=str(self.base / "public"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        home = self.directory / "home"
        home.mkdir()
        env = dict(os.environ, HOME=str(home), SRVROS_DESKTOP_HOME=str(home),
                   SRVROS_PROFILE_ID="12345678-1234-4234-8234-123456789abc",
                   XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
                   XDG_CACHE_HOME=str(home / ".cache"))

        def native(*args):
            return subprocess.check_output([repo.OS / "build/tools/srvpkg-host", *args],
                                           timeout=30, text=True, env=env)

        native("update", origin, response)
        self.command(self.base, "root-request")
        request = self.base / "request-2.json"
        self.command(self.signer, "sign-root", request, "--sha256", digest(request))
        second = self.signer / "2.root.json"
        self.command(self.base, "rotate-root", "--signed-root", second, "--sha256", digest(second))
        self.rotate(self.approval())
        self.command(self.base, "check")
        native("rotate-root", "3")
        self.assertIn("Root version: 3", native("source"))
        self.assertIn("example.hello", native("search", "Hello"))
        cache = self.directory / "cache"
        cache.mkdir()
        client = Updater(str(cache), origin + "/metadata/", target_base_url=origin + "/",
                         bootstrap=response.read_bytes())
        client.refresh()
        target = repo.read_catalog(self.state)["packages"]["example.hello"]["path"]
        self.assertEqual(client.get_targetinfo(target).custom["id"], "example.hello")
        self.assertFalse(list(self.base.rglob("root.pem")))
        self.assertFalse(list((self.base / "public").rglob("*.pem")))
        self.assertEqual([p.name for p in self.signer.rglob("*.pem")], ["root.pem"] * 3)
        for p in self.signer.rglob("*.pem"):
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_handoff_checks_and_retries(self):
        repo.initialize(self.base, offline=True)
        with self.assertRaisesRegex(ValueError, "accept-root"):
            repo.publish(self.base, [])
        request = repo.request_root(self.base)
        with self.assertRaisesRegex(ValueError, "SHA256"):
            mirror_keys.sign_root(self.signer, request, "0" * 64)
        self.assertFalse(self.signer.exists())
        with patch.object(mirror_keys, "_export", side_effect=OSError("lost export")):
            with self.assertRaises(OSError):
                mirror_keys.sign_root(self.signer, request, digest(request))
        saved = (self.signer / "private/root-1/root.json").read_bytes()
        response = self.approval()
        self.assertEqual(saved, response.read_bytes())
        response.unlink()
        self.assertEqual(saved, self.approval().read_bytes())
        with self.assertRaisesRegex(ValueError, "SHA256"):
            repo.accept_initial_root(self.base, response, "0" * 64)
        other = self.directory / "other"
        repo.initialize(other, offline=True)
        foreign = repo.request_root(other)
        with self.assertRaisesRegex(ValueError, "already approved"):
            mirror_keys.sign_root(self.signer, foreign, digest(foreign))
        with self.assertRaisesRegex(ValueError, "canonical request"):
            repo.accept_initial_root(other, response, digest(response))
        self.assertFalse((other / "private/root.json").exists())
        repo.accept_initial_root(self.base, response, digest(response))
        repo.accept_initial_root(self.base, response, digest(response))
        with self.assertRaisesRegex(ValueError, "dedicated"):
            mirror_keys.sign_root(self.base, foreign, digest(foreign))

    def test_reject_bad_requests_and_expired_or_modified_roots(self):
        repo.initialize(self.base, offline=True)
        request = repo.request_root(self.base)
        bad = self.directory / "invalid"
        proposed = json.loads(request.read_bytes())
        proposed["keys"]["targets"] = proposed["keys"]["snapshot"]
        bad.write_bytes(mirror_keys._encode(proposed))
        with self.assertRaisesRegex(ValueError, "distinct"):
            mirror_keys.sign_root(self.signer, bad, digest(bad))
        self.assertFalse(self.signer.exists())
        with self.assertRaisesRegex(ValueError, "dedicated"):
            mirror_keys.sign_root(self.base / "public", request, digest(request))
        response = self.approval()
        doc = repo.Metadata.from_bytes(response.read_bytes())
        doc.signed.expires -= timedelta(days=366)
        doc.sign(repo.role_signer(self.signer / "private/root-1", "root"))
        bad.write_bytes(doc.to_bytes(repo.SERIALIZER))
        with self.assertRaisesRegex(ValueError, "expired"):
            repo.accept_initial_root(self.base, bad, digest(bad))
        doc.signed.expires += timedelta(days=365)
        bad.write_bytes(doc.to_bytes(repo.SERIALIZER))
        with self.assertRaisesRegex(ValueError, "invalid offline root"):
            repo.accept_initial_root(self.base, bad, digest(bad))
        self.assertFalse((self.state / "root.json").exists())
        repo.accept_initial_root(self.base, response, digest(response))
        (self.state / "root.json").write_bytes(bad.read_bytes())
        with self.assertRaisesRegex(ValueError, "offline approval"):
            repo.read_catalog(self.state)

    def test_prepared_keys_do_not_change_active_generation(self):
        self.init()
        repo.publish(self.base, [repo.hello(self.base, 1)])
        request = repo.request_root(self.base)
        saved = request.read_bytes()
        request.unlink()
        repo.publish(self.base, [])
        self.assertNotIn("root_version", repo.read_catalog(self.state))
        self.assertEqual(repo.request_root(self.base).read_bytes(), saved)
        response = self.approval()
        shutil.move(self.signer / "private/root-2", self.directory / "missing")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.approval()
        shutil.move(self.directory / "missing", self.signer / "private/root-2")
        self.rotate(response)
        self.assertEqual(repo.read_catalog(self.state)["version"], 3)
        self.assertEqual(repo.read_catalog(self.state)["root_version"], 2)
        repo.check(self.base)

    def test_signer_restore_and_untrusted_transition(self):
        self.init(system=True)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        with self.assertRaisesRegex(ValueError, "approved offline root"):
            repo.publish(self.base, [], rotate=True)
        backup = self.signer.rename(self.directory / "backup")
        with self.assertRaises(FileNotFoundError):
            self.approval()
        # An untrusted successor can sign its own root but lacks prior approval.
        foreign = self.approval(adopt=True)
        with self.assertRaisesRegex(ValueError, "invalid offline root"):
            self.rotate(foreign)
        self.assertEqual(repo.read_catalog(self.state)["version"], 1)
        self.signer.rename(self.directory / "untrusted")
        shutil.copytree(backup, self.signer)
        self.rotate(self.approval())
        repo.check(self.base)
        self.assertEqual(repo.read_catalog(self.state)["root_version"], 2)

    def test_migrate_local_root_and_rotate_with_extras(self):
        repo.initialize(self.base)
        signer = self.directory / "extras"
        repo.extras_init(signer, self.state / "publisher.pub")
        package = repo.hello(self.base, 1)
        repo.publish(self.base, [package], delegate=["example.hello"], extras_key=signer / "extras.pub",
                     extras_metadata=repo.sign_extras(signer, 1, [package]))
        next_root = self.approval(adopt=True)
        with self.assertRaisesRegex(ValueError, "signed extras"):
            self.rotate(next_root)
        self.rotate(next_root, extras_metadata=repo.sign_extras(signer, 2, [package]))
        self.assertFalse((self.state / "roles-2/root.pem").exists())
        self.assertEqual(len(repo.Metadata.from_bytes((self.state / "roles-2/root.json").read_bytes()).signatures), 2)
        self.rotate(self.approval(), extras_metadata=repo.sign_extras(signer, 3, [package]))
        repo.check(self.base)
        self.assertFalse((self.state / "roles-3/extras.pem").exists())

    def test_release_snapshot_uses_offline_root_pins(self):
        self.init()
        repo.publish(self.base, [repo.hello(self.base, 1)])
        store = self.directory / "releases"
        for version in (1, 2):
            if version > 1:
                self.rotate(self.approval())
            release.release(self.base, store, "stage")
            release.release(self.base, store, "promote", version, "stable")
            self.assertEqual(release.release(self.base, store, "check", 1)["root_version"], 1)
        renewed = release.release(self.base, store, "renew", channel="stable")
        self.assertEqual((renewed["generation"], renewed["root_version"]), (3, 2))
        snapshot = store / "generation-2/catalog.json"
        catalog = json.loads(snapshot.read_bytes())
        catalog["offline_root"] = "0" * 64
        snapshot.write_text(json.dumps(catalog))
        with self.assertRaisesRegex(ValueError, "offline approval"):
            release.release(self.base, store, "check", 2)
        self.assertFalse(list(store.rglob("*.pem")))

    def test_interrupt_before_and_after_reservation(self):
        self.init()
        repo.publish(self.base, [repo.hello(self.base, 1)])
        original = repo.replace
        for generation, interrupted in ((2, "catalog.json"), (3, "timestamp.json")):
            approval = self.approval()

            def fail(path, data):
                if path.name == interrupted:
                    raise OSError("interrupted")
                original(path, data)

            with patch.object(repo, "replace", side_effect=fail), self.assertRaises(OSError):
                self.rotate(approval)
            if interrupted == "catalog.json":
                self.assertEqual(repo.read_catalog(self.state)["version"], generation - 1)
                repo.check(self.base)
                self.rotate(approval)
            else:
                self.assertEqual(repo.read_catalog(self.state)["version"], generation)
                with self.assertRaises(ValueError):
                    repo.check(self.base)
                repo.publish(self.base, [], strict=True)
                self.assertEqual(repo.read_catalog(self.state)["version"], generation + 1)
            repo.check(self.base)
            self.assertEqual(repo.read_catalog(self.state)["root_version"], generation)
