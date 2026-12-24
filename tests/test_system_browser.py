"""Exercise the administrator browser API with a disposable root and local TLS mirror."""
import hashlib
import os
import select
import subprocess

from cryptography.hazmat.primitives import serialization

import repo
import test_live


class SystemBrowserTest(test_live.LiveFixture):
    mirror = test_live.LiveTest.mirror
    provision = test_live.LiveTest.provision
    data_package = test_live.LiveTest.data_package
    hello = "example.system-hello"

    def browser(self, package="-", *, command="--system-list", reply=b"y", change=None, result=0):
        env = dict(os.environ, SRVPKG_SYSTEM_ROOT=str(self.root), SSL_CERT_FILE=str(self.ca))
        tool = repo.OS / "build/tests/package-browser-host"
        with subprocess.Popen([tool, command, package], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0, env=env) as browser:
            try:
                lines = []
                if change:
                    while True:
                        self.assertTrue(select.select([browser.stdout], [], [], 30)[0], "review timed out")
                        line = browser.stdout.readline()
                        if not line:
                            self.fail(f"review failed before confirmation: {browser.stderr.read()}")
                        lines.append(line)
                        if line.startswith(b"Review ready"):
                            break
                    change()
                stdout, stderr = browser.communicate(reply, timeout=30)
                output = (b"".join(lines) + stdout + stderr).decode()
                self.assertEqual(browser.returncode, result, output)
                return output
            finally:
                if browser.poll() is None:
                    browser.kill()

    def apply(self, package=hello, **kwargs):
        return self.browser(package, command="--system", **kwargs)

    def test_install_update_and_decline(self):
        self.mirror()
        self.assertIn("update first", self.browser(result=1))
        self.client("update")
        listing = self.browser()
        self.assertIn(f"{self.origin} generation 1 updates 0", listing)
        self.assertIn(f"{self.hello} install", listing)
        self.assertIn("Review the system installation first",
                      self.browser(self.hello, command="--system-direct", result=1))
        self.assertIn("Review ready 1", self.apply(reply=b"n", result=2))
        self.assertFalse(self.version.exists())
        for changed in (b"x", b"s", b"v"):
            self.assertIn("package plan changed", self.apply(reply=changed, result=1))
            self.assertFalse(self.version.exists())
        output = self.apply()
        self.assertIn(f"Verified {self.hello} 1.0.0-1", output)
        key = serialization.load_pem_public_key((self.base / "private/publisher.pub").read_bytes())
        spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertIn("System publisher " + hashlib.sha256(spki).hexdigest(), output)
        self.assertIn("revision 1", self.version.read_text())
        self.assertIn(f"{self.hello} current 1.0.0-1", self.browser())
        self.apply(result=1)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        self.client("update")
        listing = self.browser()
        self.assertIn("generation 2 updates 1", listing)
        self.assertIn(f"{self.hello} update 1.0.0-1", listing)
        self.assertIn("Review ready 1", self.apply())
        self.assertIn("revision 2", self.version.read_text())
        self.client("rollback")
        self.assertIn("revision 1", self.version.read_text())

    def test_changed_catalog_or_installation_invalidates_review(self):
        self.mirror()
        self.client("update")

        def advance():
            repo.publish(self.base, [repo.hello(self.base, 2)])
            self.client("update")

        self.assertIn("review again", self.apply(change=advance, result=1))
        self.assertFalse(self.version.exists())
        other = self.data_package("example.other", "share/other")
        self.assertIn("review again", self.apply(change=lambda: self.client("install", other), result=1))
        self.assertFalse(self.version.exists())
        self.assertIn("generation 1.", self.client("check"))
        self.assertIn("is held", self.apply(change=lambda: self.client("hold", self.hello), result=1))
        self.assertIn(f"{self.hello} held", self.browser())
        self.assertFalse(self.version.exists())

    def test_dependency_confirmation_and_holds(self):
        pin = dict(id="example.core", version="1.0.0", revision=2)
        parent = self.data_package("example.manual", "share/manual", [pin])
        dep = self.data_package("example.core", "share/core")
        self.mirror(parent, dep)
        self.client("update")
        blocked = self.apply("example.manual", change=lambda: self.client("hold", "example.core"), result=1)
        self.assertIn("Review ready 2", blocked)
        self.assertIn("dependency is held", blocked)
        self.assertIn("dependency is held", self.apply("example.manual", result=1))
        self.assertFalse((self.volume / "share/core").exists())
        self.client("unhold", "example.core")
        output = self.apply("example.manual")
        self.assertLess(output.index("Verified example.core"), output.index("Verified example.manual"))
        self.assertIn("generation 1.", self.client("check"))
        self.assertTrue((self.volume / "share/core").exists())
        self.assertTrue((self.volume / "share/manual").exists())

    def test_local_floor_recovery_and_boot_trust(self):
        self.mirror()
        self.client("update")
        newer = repo.hello(self.base, 2)
        self.client("install", newer, interrupt="applied")
        self.assertIn("recover", self.browser(result=1))
        self.client("recover")
        self.client("install", newer)
        self.assertIn(f"{self.hello} newer 1.0.0-2", self.browser())
        saved = self.version.read_bytes()
        self.version.write_bytes(b"modified")
        self.assertIn("modified", self.browser(result=1))
        self.version.write_bytes(saved)
        self.client("remove", self.hello)
        self.assertIn(f"{self.hello} suspended", self.browser())
        self.apply(result=1)
        self.assertFalse(self.version.exists())
        self.key.unlink()
        self.assertIn("publisher key", self.browser(result=1))

    def test_clock_regression_while_waiting_for_confirmation(self):
        self.mirror()
        self.client("update")
        clock = self.volume / "var/srvpkg/repository/clock"

        def checkpoint(stamp):
            return stamp + b"\n" + hashlib.sha256(stamp).hexdigest().encode() + b"\n"

        earlier = checkpoint(b"2020-01-01T00:00:00Z")
        future = checkpoint(b"2099-01-01T00:00:00Z")
        clock.write_bytes(earlier)

        def advance_checkpoint():
            # Browsing and a successful preview leave the checkpoint unchanged.
            self.assertEqual(clock.read_bytes(), earlier)
            clock.write_bytes(future)

        output = self.apply(change=advance_checkpoint, result=1)
        self.assertIn("Review ready 1", output)
        self.assertIn("clock moved backwards", output)
        self.assertIn("clock moved backwards", self.browser(result=1))
        self.assertEqual(clock.read_bytes(), future)
        self.assertFalse(self.version.exists())
        clock.write_bytes(earlier)
        self.apply()
        self.assertGreater(clock.read_bytes(), earlier)
        self.assertIn("revision 1", self.version.read_text())
