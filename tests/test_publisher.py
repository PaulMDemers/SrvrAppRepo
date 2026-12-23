"""Offline checks for a static application mirror and proposed publications."""

import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

import mirror_check
import repo


class PublisherTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.base = Path(root.name)
        self.state = self.base / "private"
        self.public = self.base / "public"
        repo.initialize(self.base)
        self.first = repo.hello(self.base, 1)

    def snapshot(self):
        return {p.relative_to(self.base): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}

    def test_dry_run_first_publication_and_paired_upgrade(self):
        # A preview does not need the metadata signing keys.
        key = self.state / "targets.pem"
        parked = key.rename(self.state / "parked")
        repo.publish(self.base, [self.first], dry_run=True)
        self.assertFalse(self.public.exists())
        self.assertEqual(json.loads((self.state / "catalog.json").read_bytes())["version"], 0)
        parked.rename(key)
        postcard = repo.build_app(self.base, "postcard", 1)
        repo.publish(self.base, [self.first, postcard], strict=True)
        repo.check(self.base)
        second = repo.hello(self.base, 2)
        pair = repo.build_app(self.base, "postcard", 2, hello_revision=2)
        before = self.snapshot()
        for mode in ({"dry_run": True}, {"strict": True}):
            with self.assertRaisesRegex(ValueError, "example.postcard requires example.hello 1.0.0-1"):
                repo.publish(self.base, [second], **mode)
            self.assertEqual(before, self.snapshot())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            repo.publish(self.base, [second, pair], dry_run=True)
        self.assertIn("Would publish generation 2", output.getvalue())
        self.assertEqual(before, self.snapshot())
        repo.publish(self.base, [second, pair], strict=True)
        repo.check(self.base)

    def test_offline_check_rejects_inconsistent_mirror(self):
        repo.publish(self.base, [self.first])
        metadata = self.public / "metadata"
        for path in [metadata / "1.root.json", metadata / "timestamp.json",
                     metadata / "snapshot.json", metadata / "targets.json",
                     next((self.public / "pool").glob("*.srvpkg"))]:
            data = path.read_bytes()
            path.write_bytes(data[:-1] + b"!")
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                repo.check(self.base)
            path.write_bytes(data)
        path = self.state / "catalog.json"
        raw = path.read_bytes()
        catalog = json.loads(raw)
        catalog["version"] += 1
        path.write_text(json.dumps(catalog))
        with self.assertRaisesRegex(ValueError, "version differs"):
            repo.check(self.base)
        path.write_bytes(raw)
        repo.publish(self.base, [], datetime.now(timezone.utc) - timedelta(days=2))
        with self.assertRaisesRegex(ValueError, "expired timestamp"):
            repo.check(self.base)
        repo.publish(self.base, [], strict=True)
        repo.check(self.base)

    def test_root_rotation_preserves_history_and_signer(self):
        repo.publish(self.base, [self.first])
        publisher = (self.state / "publisher.hex").read_bytes()
        repo.publish(self.base, [], rotate=True)
        repo.publish(self.base, [], rotate=True)
        repo.publish(self.base, [], strict=True)
        self.assertEqual((self.state / "publisher.hex").read_bytes(), publisher)
        metadata = self.public / "metadata"
        export = self.base / "export"
        repo.export(self.base, export)
        self.assertEqual({f.name for f in (export / "metadata").glob("*.root.json")},
                         {"1.root.json", "2.root.json", "3.root.json"})
        for name in repo.ROLES:
            old = self.state / (name + ".pem")
            self.assertNotEqual(old.read_bytes(), (self.state / "roles-2" / old.name).read_bytes())
        (metadata / "2.root.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            repo.check(self.base)
        repo.publish(self.base, [])
        repo.check(self.base)

    def test_delegation_assignments_preserve_release_floors(self):
        repo.publish(self.base, [self.first])
        postcard = repo.build_app(self.base, "postcard", 1)
        before = self.snapshot()
        for options in (dict(delegate=["unknown"]), dict(reclaim=["example.hello"]),
                        dict(delegate=["example.hello"], reclaim=["example.hello"])):
            with self.assertRaisesRegex(ValueError, "delegation"):
                repo.publish(self.base, [], **options)
        repo.publish(self.base, [postcard], delegate=["example.postcard"], dry_run=True)
        self.assertEqual(before, self.snapshot())
        repo.publish(self.base, [postcard], delegate=["example.postcard"])
        self.assertEqual((self.state / "extras.pem").stat().st_mode & 0o777, 0o600)
        repo.publish(self.base, [], withdraw=["example.postcard"])
        repo.check(self.base)
        child = self.public / "metadata/extras.json"
        self.assertFalse(repo.Metadata.from_bytes(child.read_bytes()).signed.targets)
        with self.assertRaisesRegex(ValueError, "newer release"):
            repo.publish(self.base, [postcard])
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 2, hello_revision=1)])
        targets = repo.Metadata.from_bytes(child.read_bytes()).signed.targets
        self.assertEqual([t.custom["id"] for t in targets.values()], ["example.postcard"])
        repo.check(self.base)

    def test_delegation_missing_key_and_system_scope(self):
        repo.publish(self.base, [self.first], delegate=["example.hello"])
        (self.state / "extras.pem").unlink()
        before = self.snapshot()
        with self.assertRaises(FileNotFoundError):
            repo.publish(self.base, [])
        self.assertEqual(before, self.snapshot())
        system = self.base / "system"
        repo.initialize(system, system=True)
        with self.assertRaisesRegex(ValueError, "profile mirror"):
            repo.publish(system, [], delegate=["example.system-hello"])

    def test_root_rotation_requires_the_current_signer(self):
        repo.publish(self.base, [self.first])
        (self.state / "root.pem").write_bytes((self.state / "targets.pem").read_bytes())
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "invalid root"):
            repo.publish(self.base, [], rotate=True)
        self.assertEqual(self.snapshot(), before)

    def test_strict_checks_new_metadata_before_publication(self):
        repo.publish(self.base, [self.first])
        (self.state / "targets.pem").write_bytes((self.state / "timestamp.pem").read_bytes())
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "invalid targets"):
            repo.publish(self.base, [], strict=True)
        self.assertEqual(before, self.snapshot())

    def test_withdrawal_protects_pins_and_release_floor(self):
        postcard = repo.build_app(self.base, "postcard", 1)
        repo.publish(self.base, [self.first, postcard])
        before = self.snapshot()
        for requested, reason in [(["example.hello"], "requires example.hello"),
                                  (["example.other"], "unlisted"),
                                  (["example.hello", "example.postcard"], "1 to 128")]:
            with self.assertRaisesRegex(ValueError, reason):
                repo.publish(self.base, [], withdraw=requested)
        repo.publish(self.base, [], withdraw=["example.postcard"], dry_run=True)
        self.assertEqual(self.snapshot(), before)
        repo.publish(self.base, [], withdraw=["example.postcard"])
        self.assertEqual(len(list((self.public / "pool").glob("*.srvpkg"))), 2)
        repo.check(self.base)
        withdrawn = self.snapshot()
        with self.assertRaisesRegex(ValueError, "newer release"):
            repo.publish(self.base, [postcard])
        self.assertEqual(withdrawn, self.snapshot())
        repo.publish(self.base, [repo.build_app(self.base, "postcard", 2, hello_revision=1)], strict=True)
        repo.check(self.base)

    def test_export_only_indexes_verified_content(self):
        repo.publish(self.base, [self.first])
        repo.publish(self.base, [repo.hello(self.base, 2)])
        (self.public / "unrelated").write_text("ignore this")
        (self.public / "pool/other").symlink_to(self.state / "catalog.json")
        (self.public / "metadata/notes").write_text("not public")
        output = self.base / "static"
        repo.export(self.base, output)
        self.assertEqual({p.name for p in output.iterdir()}, {"metadata", "pool"})
        self.assertEqual({p.name for p in (output / "metadata").iterdir()},
                         {"1.root.json", "targets.json", "snapshot.json", "timestamp.json"})
        archive, = (output / "pool").iterdir()
        original = self.public / "pool" / archive.name
        self.assertEqual(archive.read_bytes(), original.read_bytes())
        self.assertFalse(archive.samefile(original))
        with self.assertRaisesRegex(ValueError, "already exists"):
            repo.export(self.base, output)
        with self.assertRaisesRegex(ValueError, "outside"):
            repo.export(self.base, self.public / "copy")
        original.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "wrong length"):
            repo.export(self.base, self.base / "damaged")
        self.assertFalse((self.base / "damaged").exists())

    def test_default_keeps_inconsistent_fixture_support(self):
        postcard = repo.build_app(self.base, "postcard", 1)
        repo.publish(self.base, [postcard])
        with self.assertRaisesRegex(ValueError, "example.hello"):
            repo.check(self.base)
        repo.publish(self.base, [self.first], strict=True)
        repo.check(self.base)


class GraphTest(unittest.TestCase):
    @staticmethod
    def item(name, *pins, size=0):
        return {"applications": [{"id": name}], "files": [{"size": size}],
                "requires": [{"id": dep, "version": "1", "revision": 1} for dep in pins],
                "version": "1", "revision": 1}

    def test_cycles_owners_and_shared_nodes(self):
        with self.assertRaisesRegex(ValueError, "cycle"):
            mirror_check.graph({"a": self.item("a", "b"), "b": self.item("b", "a")})
        with self.assertRaisesRegex(ValueError, "claimed"):
            mirror_check.graph({"a": self.item("a"), "b": self.item("a")})
        shared = {"root": self.item("root", "left", "right"), "left": self.item("left", "base"),
                  "right": self.item("right", "base"), "base": self.item("base", size=33 << 20)}
        mirror_check.graph(shared)
        shared["left"]["files"][0]["size"] = 31 << 20
        with self.assertRaisesRegex(ValueError, "64 MiB"):
            mirror_check.graph(shared)

    def test_download_limit_per_root(self):
        graph = {str(i): self.item(str(i), str(i + 1)) for i in range(15)}
        graph["15"] = self.item("15")
        graph["unrelated"] = self.item("unrelated")
        mirror_check.graph(graph)
        graph["parent"] = self.item("parent", "0")
        with self.assertRaisesRegex(ValueError, "16 downloads"):
            mirror_check.graph(graph)
