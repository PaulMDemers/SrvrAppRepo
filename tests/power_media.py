"""Run real live catalog bytes through SrvrOS exFAT write and flush faults."""
import re
import struct
import subprocess
import sys

import repo
from test_live import LiveFixture

sys.path.insert(0, str(repo.OS / "tools"))
from exfat_test_image import ExfatFixture
from test_storage_leases import empty_image


class PowerMediaTest(LiveFixture):
    def driver(self, operation, *faults, status=0):
        result = subprocess.run([repo.OS / "build/tests/exfat-driver", self.image, operation,
                                 *map(str, faults)], timeout=30, capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout

    def records(self):
        fs = ExfatFixture(self.image.read_bytes())
        self.assertEqual(fs.read("anchor.txt"), b"unchanged")
        return {name: fs.read("srvpkg/" + name) for name, _ in fs.entries(fs.read("srvpkg"))}

    def test_journal_media_faults(self):
        self.client("install", self.first)
        store = self.volume / "var/srvpkg"
        old = (store / "active").read_bytes()
        self.client("install", repo.hello(self.base, 2), interrupt="active")
        new = (store / "active").read_bytes()
        pending = (store / "pending").read_bytes()
        self.image = self.base / "candidate.exfat"
        self.image.write_bytes(empty_image(4 * 1024 * 1024).data)
        self.driver("seed")
        seed = self.image.read_bytes()
        stage = ".srvpkg-live.tmp"
        prepared = {"active": old, "pending": pending}
        committed = {"active": new, "pending": pending}
        for operation, before, after in (
                ("package-intent", {"active": old, stage: pending}, prepared),
                ("package-commit", {**prepared, stage: new}, committed),
                ("package-finish", committed, {"active": new})):
            fixture = ExfatFixture(seed)
            fixture.add_directory_files("srvpkg", before)
            self.image.write_bytes(fixture.data)
            output = self.driver(operation)
            self.assertIn("operation=PASS", output)
            self.assertEqual(self.records(), after)
            writes, flushes = map(int, re.search(r"complete writes=(\d+) flushes=(\d+)", output).groups())
            self.assertGreater(min(writes, flushes), 0)
            # The host driver numbers block-device calls starting at one.
            for index, (fault, total, status) in enumerate((
                    ("write-error", writes, 0), ("write-cut", writes, 77),
                    ("flush-error", flushes, 0), ("flush-cut", flushes, 78),
                    ("half-write", writes, 79))):
                for boundary in range(1, total + 1):
                    with self.subTest(operation=operation, fault=fault, boundary=boundary):
                        self.image.write_bytes(fixture.data)
                        output = self.driver(operation, *([0] * index), boundary, status=status)
                        if not status:
                            self.assertIn("operation=FAIL", output)
                        snapshot = self.image.read_bytes()
                        if struct.unpack_from("<H", snapshot, 106)[0] & 6:
                            self.driver("inspect-cut")
                            self.assertEqual(self.image.read_bytes(), snapshot)
                        else:
                            self.driver("allocation-check")
                            records = self.records()
                            self.assertTrue(records == before or records == after,
                                            f"unexpected clean catalog set {list(records)}")
                print(f"{operation} {fault} {total} boundaries", flush=True)
