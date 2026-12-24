"""Audit deployed release trees without any working catalog or private key."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import audit
import release
import repo


class AuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.base = self.work / "publisher"
        self.store = self.work / "releases"
        self.tree = self.base / "public"
        self.root = self.work / "trusted.root.json"
        self.key = self.work / "publisher.pub"

    def initialize(self, system=False):
        repo.initialize(self.base, system=system)
        shutil.copyfile(self.base / "private/root.json", self.root)
        shutil.copyfile(self.base / "private/publisher.pub", self.key)

    def command(self, *args, status=0):
        result = subprocess.run([sys.executable, repo.HERE / "audit.py", self.tree, "--root", self.root,
                                 "--publisher", self.key, *args], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        if "--json" in args:
            report = json.loads(result.stdout)
            self.assertEqual(report["ok"], status == 0)
            return report
        return result.stderr if status else result.stdout

    def test_promoted_delegation_from_bootstrap_and_rotated_pins(self):
        self.initialize()
        repo.publish(self.base, [repo.hello(self.base, 1), repo.build_app(self.base, "postcard", 1)],
                     delegate=["example.hello"])
        repo.publish(self.base, [], rotate=True)
        latest = self.work / "rotated.json"
        shutil.copyfile(self.base / "private/roles-2/root.json", latest)
        self.key = self.work / "publisher.hex"
        shutil.copyfile(self.base / "private/publisher.hex", self.key)
        staged = release.release(self.base, self.store, "stage")
        release.release(self.base, self.store, "promote", 2, "stable")
        self.tree = self.store / "stable"
        shutil.rmtree(self.base)
        (self.store / "generation-2/catalog.json").unlink()
        (self.store / ".identity").unlink()
        report = self.command("--json", "--min-hours", "1", "--min-generation", "2")
        self.assertEqual(report["generation"], 2)
        self.assertEqual(report["channel"], "stable")
        self.assertEqual(report["packages"], 2)
        self.assertEqual(report["root_version"], 2)
        self.assertEqual(report["pinned_root_version"], 1)
        self.assertTrue(report["delegated"])
        self.assertEqual(report["timestamp_sha256"], staged["timestamp_sha256"])
        self.root = latest
        self.assertIn("OK profile generation 2", self.command())
        stale = self.command("--json", "--min-generation", "3", status=1)
        self.assertIn("generation 2", stale["error"])
        self.assertIn("deployment window", self.command("--min-hours", "25", status=1))
        self.tree.unlink()
        (self.store / "generation-2").rename(self.store / "generation-9")
        self.tree.symlink_to("generation-9/public")
        self.assertIn("channel generation", self.command("--json", status=1)["error"])

    def test_tampering_and_untrusted_pins(self):
        self.initialize()
        repo.publish(self.base, [repo.hello(self.base, 1)], delegate=["example.hello"])
        repo.publish(self.base, [], rotate=True)
        other = self.work / "other"
        repo.initialize(other)
        with self.assertRaisesRegex(ValueError, "pinned root"):
            audit.audit(self.tree, other / "private/root.json", self.key)
        with self.assertRaisesRegex(ValueError, "independent"):
            audit.audit(self.tree, self.tree / "metadata/1.root.json", self.key)
        with self.assertRaisesRegex(ValueError, "publisher pin"):
            audit.audit(self.tree, self.root, other / "private/publisher.pub")
        metadata = self.tree / "metadata"
        for name in ("2.root", "timestamp", "snapshot", "targets", "extras"):
            with self.subTest(name=name):
                path = metadata / (name + ".json")
                original = path.read_bytes()
                parsed = json.loads(original)
                parsed["signatures"][0]["sig"] = "00" * 64
                path.write_text(json.dumps(parsed, sort_keys=True, separators=(",", ":")))
                with self.assertRaisesRegex(ValueError, "invalid"):
                    audit.audit(self.tree, self.root, self.key)
                path.write_bytes(original)
        archive, = (self.tree / "pool").iterdir()
        data = archive.read_bytes()
        archive.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.assertIn("immutable", self.command("--json", status=1)["error"])
        archive.unlink()
        self.assertIn("unexpected", self.command("--json", status=1)["error"])

    def test_tree_boundaries_and_concurrent_promotion(self):
        self.initialize()
        repo.publish(self.base, [repo.hello(self.base, 1)])
        self.store.mkdir()
        directory = self.store / "generation-1"
        directory.mkdir()
        self.tree.rename(directory / "public")
        self.tree = self.store / "testing"
        self.tree.symlink_to("generation-1/public")
        with patch.object(release, "channel_generation", side_effect=(1, 2)):
            with self.assertRaisesRegex(ValueError, "changed during audit"):
                audit.audit(self.tree, self.root, self.key)
        (self.tree / "unexpected").touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            audit.audit(self.tree, self.root, self.key)
        (self.tree / "unexpected").unlink()
        path = self.tree / "metadata/timestamp.json"
        moved = path.rename(self.work / "timestamp.json")
        path.symlink_to(moved)
        with self.assertRaisesRegex(ValueError, "linked"):
            audit.audit(self.tree, self.root, self.key)
        self.tree.unlink()
        self.tree.symlink_to("../external")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            audit.audit(self.tree, self.root, self.key)

    def test_expired_metadata_and_incomplete_graph(self):
        self.initialize()
        postcard = repo.build_app(self.base, "postcard", 1)
        repo.publish(self.base, [postcard], now=datetime.now(timezone.utc) - timedelta(days=2))
        with self.assertRaisesRegex(ValueError, "expired timestamp"):
            audit.audit(self.tree, self.root, self.key)
        repo.publish(self.base, [])
        with self.assertRaisesRegex(ValueError, "requires example.hello"):
            audit.audit(self.tree, self.root, self.key)

    def test_system_scope_and_copied_directory(self):
        self.initialize(system=True)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        self.tree = shutil.copytree(self.tree, self.work / "deployed")
        shutil.rmtree(self.base)
        report = self.command("--scope", "system", "--json")
        self.assertEqual(report["scope"], "system")
        self.assertNotIn("channel", report)
        self.assertIn("scope", self.command("--json", status=1)["error"])
