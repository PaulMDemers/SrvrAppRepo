"""Exercise unattended updates only against a disposable live root and local TLS mirror."""
import os
import shutil
import subprocess
import threading
from unittest import mock

import repo
import test_live


class AutomaticSystemTest(test_live.LiveFixture):
    mirror = test_live.LiveTest.mirror
    provision = test_live.LiveTest.provision
    data_package = test_live.LiveTest.data_package

    def auto(self, *args, **kwargs):
        return self.client("auto-update", *args, **kwargs)

    @property
    def store(self):
        return self.volume / "var/srvpkg"

    def enroll(self):
        self.mirror()
        self.client("update")
        self.client("install", "--repo", "example.system-hello")
        self.auto("enable")
        repo.publish(self.base, [repo.hello(self.base, 2)])

    def test_opt_in_scope_and_preview(self):
        self.assertIn("disabled.", self.auto("status"))
        self.mirror()
        self.assertIn("update first", self.auto("enable", ok=False))
        for args in [(), ("check", "--plan"), ("refresh-only", "--with-dependencies"),
                     ("enable", "--all"), ("disable", "extra")]:
            self.auto(*args, ok=False)
        self.assertIn("disabled", self.auto("check", ok=False))
        self.assertFalse((self.store / "repository/active").exists())
        self.client("update")
        self.client("install", self.first)
        self.assertIn("refresh only", self.auto("refresh-only"))
        repo.publish(self.base, [repo.hello(self.base, 2)])
        active = (self.store / "active").read_bytes()
        self.assertIn("generation 2", self.auto("check"))
        self.assertIn("1.0.0-2", self.client("search"))
        self.assertIn("revision 1", self.version.read_text())
        self.auto("enable")
        self.assertIn("installed packages.", self.auto("status"))
        cache = set(self.store.iterdir())
        self.assertIn("Replace example.system-hello", self.auto("plan"))
        self.assertEqual(cache, set(self.store.iterdir()))
        self.assertEqual(active, (self.store / "active").read_bytes())
        self.assertIn("Activated live system generation 2.", self.auto("check"))
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("No live system changes", self.auto("check"))
        self.client("rollback")
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("disabled.", self.auto("status"))
        self.assertIn("disabled", self.auto("check", ok=False))

    def test_new_dependencies_require_consent(self):
        first = self.data_package("example.manual", "share/manual", revision=1)
        self.mirror(first)
        self.client("update")
        self.client("install", first)
        self.auto("enable")
        pin = dict(id="example.core", version="1.0.0", revision=1, before_version="1.0.0", before_revision=4)
        second = self.data_package("example.manual", "share/manual", [pin])
        dep = self.data_package("example.core", "share/core")
        repo.publish(self.base, [second, dep, self.first])
        self.assertIn("--with-dependencies", self.auto("check", ok=False))
        self.assertIn("--with-dependencies", self.auto("plan", ok=False))
        self.assertIn("generation 1.", self.client("check"))
        self.assertFalse((self.volume / "share/core").exists())
        self.auto("enable", "--with-dependencies")
        self.assertIn("installed packages and new dependencies.", self.auto("status"))
        self.assertIn("Install example.core", self.auto("plan"))
        self.auto("check")
        self.assertIn("example.core", self.client("check"))
        self.assertFalse(self.version.exists())
        self.client("rollback")
        self.assertFalse((self.volume / "share/core").exists())
        self.assertIn("disabled.", self.auto("status"))

    def test_policy_damage_and_changed_trust_stop_updates(self):
        self.enroll()
        record = self.store / "auto-update"
        saved = record.read_bytes()
        record.chmod(0o666)
        self.auto("check", ok=False)
        record.chmod(0o600)
        record.write_bytes(saved[:-1])
        self.auto("status", ok=False)
        self.auto("check", ok=False)
        record.write_bytes(saved)
        self.key.write_text("00" * 32)
        self.assertIn("stale", self.auto("check", ok=False))
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("1.0.0-1", self.client("search"))
        self.auto("disable")
        self.assertFalse(record.exists())

    def test_failed_rotation_revokes_before_root_change(self):
        self.enroll()
        saved = (self.store / "auto-update").read_bytes()
        repo.publish(self.base, [], rotate=True)
        timestamp = self.base / "public/metadata/timestamp.json"
        signed = timestamp.read_bytes()
        timestamp.unlink()
        self.client("rotate-root", "2", ok=False)
        self.assertIn("disabled.", self.auto("status"))
        timestamp.write_bytes(signed)
        self.assertIn("root 2", self.client("update"))
        (self.store / "auto-update").write_bytes(saved)
        self.assertIn("stale", self.auto("check", ok=False))
        self.assertIn("revision 1", self.version.read_text())

    def test_bad_archive_or_failed_refresh_never_installs(self):
        self.enroll()
        self.client("update")
        timestamp = self.base / "public/metadata/timestamp.json"
        signed = timestamp.read_bytes()
        timestamp.unlink()
        self.auto("check", ok=False)
        self.assertIn("revision 1", self.version.read_text())
        timestamp.write_bytes(signed)
        for archive in (self.base / "public/pool").glob("*.srvpkg"):
            archive.write_bytes(b"X" + archive.read_bytes()[1:])
        self.assertIn("hash mismatch", self.auto("check", ok=False))
        self.assertIn("generation 1.", self.client("check"))
        self.assertFalse((self.store / "pending").exists())

    def test_busy_bundle_and_interrupted_transactions(self):
        self.enroll()
        sleeper = self.volume / "apps/SystemHello.app/Contents/bin/sleep"
        shutil.copy("/bin/sleep", sleeper)
        with subprocess.Popen([sleeper, "60"]) as process:
            try:
                self.assertIn("Close running", self.auto("check", ok=False))
            finally:
                process.terminate()
        sleeper.unlink()
        self.assertIn("revision 1", self.version.read_text())
        self.auto("check", interrupt="applied")
        self.assertIn("recover", self.auto("check", ok=False))
        self.auto("disable")
        self.client("recover")
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("disabled.", self.auto("status"))
        self.auto("enable")
        self.auto("check")
        self.client("rollback", interrupt="pending")
        self.assertFalse((self.store / "auto-update").exists())
        self.client("recover")
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("disabled.", self.auto("status"))

    def policy_change_during_download(self, expected, *command):
        self.enroll()
        original = test_live.Quiet.do_GET
        changed = threading.Event()

        def revoke(handler):
            if handler.path.startswith("/pool/"):
                # Bound the wait so a regression in lock ordering fails this test.
                result = subprocess.run([repo.OS / "build/tools/srvpkg-host", "system", *command],
                                        capture_output=True, timeout=5,
                                        env=dict(os.environ, SRVPKG_SYSTEM_ROOT=str(self.root)))
                if not result.returncode:
                    changed.set()
            return original(handler)

        with mock.patch.object(test_live.Quiet, "do_GET", revoke):
            self.assertIn(expected, self.auto("check", ok=False))
        self.assertTrue(changed.is_set())
        self.assertIn("revision 1", self.version.read_text())

    def test_disable_during_archive_download(self):
        self.policy_change_during_download("policy changed", "auto-update", "disable")
        self.assertIn("disabled.", self.auto("status"))

    def test_hold_during_archive_download(self):
        self.policy_change_during_download("held during download", "hold", "example.system-hello")
        self.assertIn("example.system-hello", self.client("holds"))
        self.assertIn("No live system changes", self.auto("check"))
        self.assertIn("revision 1", self.version.read_text())
        self.client("unhold", "example.system-hello")
        self.auto("check")
        self.assertIn("revision 2", self.version.read_text())

    def test_system_holds_preserve_recovery_journal(self):
        name = "example.system-hello"
        for args in [("hold",), ("holds", name), ("unhold", "bad/id"), ("hold", "../pending"),
                     ("hold", "a" * 64 + ".id"), ("hold", name, "extra")]:
            self.client(*args, ok=False)
        self.assertIn("No package holds", self.client("holds"))
        self.client("hold", name)
        self.client("hold", name)
        self.client("install", self.first, interrupt="applied")
        journal = (self.store / "pending").read_bytes()
        self.client("hold", "example.other")
        self.client("unhold", "example.other")
        self.assertEqual(journal, (self.store / "pending").read_bytes())
        self.client("recover")
        self.client("install", self.first)
        self.client("remove", name)
        self.assertEqual(name, self.client("holds").strip())
        self.client("unhold", name)
        self.client("unhold", name)
        self.assertIn("No package holds", self.client("holds"))
        self.assertIn("disabled.", self.auto("status"))

    def test_held_package_allows_independent_upgrade_and_manual_override(self):
        manual = self.data_package("example.manual", "share/manual", revision=1)
        self.mirror(self.first, manual)
        self.client("update")
        self.client("hold", "example.system-hello")
        self.client("install", self.first, manual)
        self.auto("enable")
        repo.publish(self.base, [repo.hello(self.base, 2), self.data_package("example.manual", "share/manual")])
        self.client("update")
        plan = self.auto("plan")
        self.assertIn("Held example.system-hello", plan)
        self.assertNotIn("Replace example.system-hello", plan)
        self.assertIn("Replace example.manual", plan)
        self.auto("check")
        self.assertIn("example.manual 1.0.0-2", self.client("check"))
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn("Replace example.system-hello", self.client("upgrade", "--plan"))
        self.client("upgrade")
        self.assertIn("revision 2", self.version.read_text())
        self.assertIn("example.system-hello", self.client("holds"))

    def test_hold_blocks_new_and_incompatible_dependencies(self):
        first = self.data_package("example.manual", "share/manual", revision=1)
        self.mirror(first)
        self.client("update")
        self.client("install", first)
        self.auto("enable", "--with-dependencies")
        self.client("hold", "example.core")
        pin = dict(id="example.core", version="1.0.0", revision=2)
        second = self.data_package("example.manual", "share/manual", [pin])
        dep = self.data_package("example.core", "share/core")
        repo.publish(self.base, [second, dep])
        self.client("update")
        for installed in (False, True):
            if installed:
                self.client("install", self.data_package("example.core", "share/core", revision=1))
            original = (self.store / "active").read_bytes()
            self.assertIn("dependency is held", self.auto("plan", ok=False))
            self.assertIn("dependency is held", self.auto("check", ok=False))
            self.assertEqual((self.store / "active").read_bytes(), original)
            self.assertFalse((self.store / "pending").exists())
        self.client("unhold", "example.core")
        self.auto("check")
        current = self.client("check")
        self.assertIn("example.core 1.0.0-2", current)
        self.assertIn("example.manual 1.0.0-2", current)

    def test_held_compatible_dependency_can_be_reused(self):
        first = self.data_package("example.manual", "share/manual", revision=1)
        dep = self.data_package("example.core", "share/core", revision=1)
        self.mirror(first, dep)
        self.client("update")
        self.client("install", first, dep)
        self.auto("enable")
        self.client("hold", "example.core")
        pin = dict(id="example.core", version="1.0.0", revision=1, before_version="1.0.0", before_revision=4)
        second = self.data_package("example.manual", "share/manual", [pin])
        repo.publish(self.base, [second, self.data_package("example.core", "share/core")])
        self.auto("check")
        current = self.client("check")
        self.assertIn("example.core 1.0.0-1", current)
        self.assertIn("example.manual 1.0.0-2", current)

    def test_hold_protects_reverse_dependency_constraint(self):
        pin = dict(id="example.core", version="1.0.0", revision=1)
        first = self.data_package("example.manual", "share/manual", [pin], revision=1)
        dep = self.data_package("example.core", "share/core", revision=1)
        self.mirror(first, dep)
        self.client("update")
        self.client("install", first, dep)
        self.auto("enable")
        self.client("hold", "example.manual")
        # A torn restrictive marker still means held.
        (self.store / "hold-example.manual").write_bytes(b"")
        pin["revision"] = 2
        second = self.data_package("example.manual", "share/manual", [pin])
        repo.publish(self.base, [second, self.data_package("example.core", "share/core")])
        self.assertIn("Unsatisfied live system dependency", self.auto("check", ok=False))
        self.assertIn("generation 1.", self.client("check"))
        self.client("unhold", "example.manual")
        self.auto("check")
        self.assertIn("generation 2.", self.client("check"))
