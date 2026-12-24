"""Tree command behavior plus a real SrvrOS ELF in a signed system package."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import pack_tree
import repo
from tests.test_live import LiveFixture


class TreeCommandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.executable = Path(tmp.name) / "tree"
        subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2",
                        repo.HERE / "packages/tree/tree.c", "-o", cls.executable], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "alpha/child").mkdir(parents=True)
        (self.root / "alpha/child/note").touch()
        (self.root / "beta").mkdir()
        (self.root / ".hidden").touch()
        (self.root / "file").touch()
        (self.root / "loop").symlink_to(".")

    def command(self, *args, status=0):
        result = subprocess.run([self.executable, *args], cwd=self.root, text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, status, result.stderr)
        if not status:
            self.assertFalse(result.stderr)
        return result.stdout

    def test_order_hidden_and_symlink(self):
        self.assertEqual(self.command(), (
            ".\n"
            "|-- alpha\n"
            "|   `-- child\n"
            "|       `-- note\n"
            "|-- beta\n"
            "|-- file\n"
            "`-- loop@\n"
            "\n3 directories, 3 files\n"))
        output = self.command("-a", "-L", "1")
        self.assertIn("|-- .hidden\n", output)
        self.assertNotIn("child", output)
        self.assertIn("2 directories, 3 files", output)
        self.assertEqual(self.command("-d", "-L", "1"), ".\n|-- alpha\n`-- beta\n\n2 directories\n")
        self.assertIn("1 directory, 1 file", self.command("alpha"))

    def test_arguments_and_diagnostics(self):
        self.assertEqual(self.command("--version"), "tree 1.0.0\n")
        self.assertIn("usage: tree", self.command("--help"))
        for args in (("-L", "0"), ("-L", "33"), ("-L", "x"), ("-L",), ("one", "two"), ("-x",)):
            self.command(*args, status=2)
        self.command("absent", status=1)
        self.command("file", status=1)
        (self.root / "-test").mkdir()
        (self.root / "-test/name\nwith-control").touch()
        self.assertIn("name?with-control", self.command("--", "-test"))


class TreePackageTest(LiveFixture):
    def test_system_command_install_and_rollback(self):
        executable = repo.OS / "build/srvrapprepo/tree.elf"
        debug = executable.read_bytes()
        subprocess.run([sys.executable, repo.HERE / "pack_tree.py", "--base", self.base], check=True)
        first = self.base / "tree-1.0.0-1.srvpkg"
        manifest = json.loads(repo.package_tool("inspect", first))["manifest"]
        self.assertEqual(manifest["scope"], "system")
        self.assertEqual(manifest["applications"], [])
        self.assertEqual([item["path"] for item in manifest["files"]], ["bin", "bin/tree"])
        self.assertEqual(manifest["files"][1]["mode"], 0o755)
        self.assertEqual(debug, executable.read_bytes())
        repo.publish(self.base, [self.first, first])
        repo.check(self.base)
        installed = self.volume / "bin/tree"
        self.assertIn("Verified srvros.tree", self.client("verify", first))
        self.assertIn("Install srvros.tree", self.client("plan", first))
        self.assertFalse(installed.exists())
        self.client("install", first)
        self.assertTrue(installed.read_bytes().startswith(b"\x7fELF"))
        self.assertEqual(hashlib.sha256(installed.read_bytes()).hexdigest(), manifest["files"][1]["sha256"])
        self.assertTrue(installed.stat().st_mode & 0o111)
        second = pack_tree.build(self.base, revision=2)
        self.client("install", second)
        self.assertIn("1.0.0-2", self.client("check"))
        self.client("rollback")
        self.assertIn("1.0.0-1", self.client("check"))
        self.client("remove", "srvros.tree")
        self.assertFalse(installed.exists())
        self.client("rollback")
        self.assertTrue(installed.exists())

    def test_scope_and_revision_required(self):
        other = self.base / "profile"
        repo.initialize(other)
        with self.assertRaisesRegex(ValueError, "system publisher"):
            pack_tree.build(other)
        for value in (0, 2147483648, True):
            with self.assertRaisesRegex(ValueError, "invalid tree revision"):
                pack_tree.build(self.base, value)
        self.assertFalse(list(self.base.rglob("tree-*.srvpkg")))
