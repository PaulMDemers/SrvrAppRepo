"""Stop real publisher processes on either side of durable commit boundaries."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import publisher_io as durable
import repo
import mirror_tls
import release


class PublisherPowerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.store = self.base / "releases"
        self.state = self.base / "private"
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        release.release(self.base, self.store, "stage")
        release.release(self.base, self.store, "promote", 1, "stable")

    def stop(self, point):
        script = """
import os, sys
from pathlib import Path
import repo, release
base, stop = Path(sys.argv[1]), sys.argv[2]
original = repo.replace
def write(path, data):
    if path.name == stop:
        os._exit(74)
    original(path, data)
repo.replace = write
if stop == 'switch':
    release.switch_channel = lambda *args: os._exit(74)
    release.release(base, base/'releases', 'renew', channel='stable')
else:
    repo.publish(base, [repo.hello(base, 2)], strict=True)
"""
        result = subprocess.run([sys.executable, "-c", script, self.base, point], timeout=60)
        self.assertEqual(result.returncode, 74)

    def test_before_reservation(self):
        self.stop("catalog.json")
        self.assertEqual(repo.recover(self.base)["packages"], "uncommitted")
        self.assertEqual(repo.read_catalog(self.state)["version"], 1)
        repo.check(self.base)

    def test_replay_timestamp_and_block_collection(self):
        self.stop("timestamp.json")
        self.assertEqual(repo.read_catalog(self.state)["version"], 2)
        record = json.loads((self.state / durable.PENDING).read_bytes().split(b"\n", 1)[1])
        timestamp = bytes.fromhex(dict(record["files"])["timestamp"])
        report = release.health_report(self.base, self.store)
        self.assertIn("publication-pending", [alert["code"] for alert in report["alerts"]])
        with self.assertRaisesRegex(ValueError, "pending"):
            release.collect(self.base, self.store, apply=True)
        self.assertEqual(repo.recover(self.base)["packages"], "completed")
        self.assertEqual((self.base / "public/metadata/timestamp.json").read_bytes(), timestamp)
        self.assertEqual(repo.recover(self.base)["packages"], "clean")
        repo.check(self.base)
        self.assertEqual(release.release(self.base, self.store, "stage")["generation"], 2)

    def test_next_writer_recovers_before_renewal(self):
        self.stop("targets.json")
        result = release.release(self.base, self.store, "renew", channel="stable")
        self.assertEqual(result["generation"], 3)
        repo.check(self.base)
        self.assertFalse(durable.pending(self.state))

    def test_failed_switch_never_reuses_number(self):
        self.stop("switch")
        self.assertEqual(release.channel_generation(self.store / "stable"), 1)
        self.assertEqual(release.release(self.base, self.store, "renew", channel="stable")["generation"], 3)

    def test_corrupt_intent_is_not_replayed(self):
        self.stop("snapshot.json")
        (self.state / durable.PENDING).write_bytes(b"partial")
        with self.assertRaisesRegex(ValueError, "damaged"):
            repo.recover(self.base)
        self.assertTrue(durable.pending(self.state))

    def test_local_rotation_unreserved_keys_do_not_block_retry(self):
        original = repo.replace

        def cut(path, data):
            if path.name == "catalog.json":
                raise OSError("power loss")
            original(path, data)

        with patch.object(repo, "replace", side_effect=cut), self.assertRaises(OSError):
            repo.publish(self.base, [], rotate=True)
        repo.publish(self.base, [], rotate=True)
        repo.check(self.base)
        self.assertEqual(repo.read_catalog(self.state)["root_version"], 2)
        self.assertEqual(len(list(self.state.glob(".unused-roles-2-*"))), 1)

    def test_ca_resume_with_partial_temporary_file(self):
        repo.initialize_keys(self.state / "ca", repo.ROLES)
        mirror_tls.initialize(self.state / "tls")
        original = repo.replace

        def cut(path, data):
            if path.name == "snapshot.json":
                path.with_name(".writing-" + path.name).write_bytes(data[:16])
                raise OSError("power loss")
            original(path, data)

        with patch.object(repo, "replace", side_effect=cut), self.assertRaises(OSError):
            repo.ca_publish(self.base, self.state / "tls/ca.pem")
        self.assertEqual(repo.recover(self.base)["ca"], "completed")
        metadata = self.base / "public/trust/metadata"
        self.assertEqual({p.name for p in metadata.iterdir()},
                         {"1.root.json", "targets.json", "snapshot.json", "timestamp.json"})
        self.assertEqual(repo.Metadata.from_file(str(metadata / "timestamp.json")).signed.version, 1)

    def test_sync_failure_never_switches_channel(self):
        with patch.object(durable, "tree", side_effect=OSError("flush failed")), self.assertRaises(OSError):
            release.release(self.base, self.store, "renew", channel="stable")
        self.assertEqual(release.channel_generation(self.store / "stable"), 1)
