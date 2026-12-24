"""Exercise retention only against disposable release stores."""
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import mirror_check
import release
import repo


@contextmanager
def at(when, elapsed=lambda: 0):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return (when + timedelta(seconds=elapsed())).astimezone(tz)

    with patch.object(repo, "datetime", Clock), patch.object(mirror_check, "datetime", Clock), \
            patch.object(release, "datetime", Clock):
        yield


def contents(directory):
    return {path.relative_to(directory): path.readlink() if path.is_symlink() else
            path.read_bytes() if path.is_file() else None for path in directory.rglob("*")}


class ReleaseGcTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = base = Path(tmp.name)
        store = base / "releases"
        cls.issued = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=3)
        with at(cls.issued):
            repo.initialize(base)
            repo.publish(base, [repo.hello(base, 1)], delegate=["example.hello"])
            release.release(base, store, "stage")
            release.release(base, store, "promote", 1, "stable")
            repo.publish(base, [repo.hello(base, 2)])
            release.release(base, store, "stage")
            release.release(base, store, "promote", 2, "testing")
            release.release(base, store, "renew", channel="testing")
            release.release(base, store, "promote", 2, "development")
            for _ in range(4):
                release.release(base, store, "renew", channel="development")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = shutil.copytree(self.fixture, Path(tmp.name) / "publisher", symlinks=True)
        self.store = self.base / "releases"

    def gc(self, **kwargs):
        return release.collect(self.base, self.store, **kwargs)

    def cli(self, *options):
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, "gc", *options]
        return json.loads(subprocess.check_output(command, timeout=30))

    def activate(self, channels=release.CHANNELS, age=0):
        repo.publish(self.base, [], now=datetime.now(timezone.utc) - timedelta(hours=age))
        release.release(self.base, self.store, "stage")
        for channel in channels:
            release.release(self.base, self.store, "promote", 8, channel)

    def once(self, *options, status=0):
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, "renew-due", *options]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def worker(self, *options, interval=60, passes=5, start=None):
        argv = ["release.py", "--base", str(self.base), "renew-due", "--every-minutes", str(interval), *options]
        output = io.StringIO()
        elapsed = 0

        def advance(seconds):
            nonlocal elapsed
            self.assertEqual(seconds, 60 * interval)
            elapsed += seconds
            if elapsed == passes * 60 * interval:
                raise KeyboardInterrupt

        clock = at(start, lambda: elapsed) if start else nullcontext()
        with clock, patch.object(sys, "argv", argv), redirect_stdout(output), \
                patch.object(release.time, "monotonic_ns", lambda: elapsed * 1_000_000_000), \
                patch.object(release.time, "sleep", advance), self.assertRaises(KeyboardInterrupt):
            release.main()
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_worker_requires_explicit_opt_in_and_obeys_manual_policy(self):
        self.activate()
        options = ["--keep", "1", "--grace-hours", "24", "--pin", "4", "--pin", "6"]
        before = contents(self.base)
        self.assertEqual(set(self.once()), set(release.CHANNELS))
        preview = self.once("--gc", "preview", *options)["gc"]
        self.assertEqual(preview, dict(self.cli(*options), status="preview"))
        self.assertEqual(contents(self.base), before)
        applied = self.once("--gc", "apply", *options)["gc"]
        self.assertEqual(applied["status"], "applied")
        self.assertEqual(applied["removed"], [1, 2, 3, 5])
        self.assertEqual(self.cli(*options)["candidates"], [])

    def test_worker_renews_healthy_channel_but_defers_gc_on_error(self):
        self.activate(["stable"], age=20)
        result = self.once("--gc", "apply", "--keep", "0", status=1)
        self.assertEqual(result["stable"]["status"], "renewed")
        self.assertEqual(result["development"]["status"], "error")
        self.assertEqual(result["gc"], dict(status="skipped", reason="renewal-error"))
        self.assertTrue((self.store / "generation-4").is_dir())
        for channel in release.CHANNELS:
            (self.store / channel).unlink()
        before = contents(self.store)
        result = self.once("--gc", "apply", "--keep", "0")
        self.assertEqual(result["gc"], dict(status="skipped", reason="no-active-channels"))
        self.assertEqual(contents(self.store), before)

    def test_worker_reports_gc_failure_without_losing_renewal(self):
        self.activate(age=20)
        result = self.once("--gc", "apply", "--pin", "999", status=1)
        self.assertEqual(result["gc"]["status"], "error")
        self.assertIn("unknown pinned generation", result["gc"]["error"])
        for channel in release.CHANNELS:
            self.assertEqual(result[channel]["status"], "renewed")
            self.assertEqual(release.channel_generation(self.store / channel), result[channel]["generation"])
        self.assertTrue((self.store / "generation-1").is_dir())

    def test_worker_default_daily_preview(self):
        self.activate()
        before = contents(self.store)
        results = self.worker("--gc", "preview", interval=360)
        self.assertEqual([r["gc"]["status"] for r in results],
                         ["preview", "skipped", "skipped", "skipped", "preview"])
        self.assertTrue(all(r["development"]["status"] == "fresh" for r in results))
        self.assertEqual(contents(self.store), before)

    def test_worker_reports_actual_usage_after_collecting_over_limit_store(self):
        self.activate()
        # Pad an expired snapshot with valid whitespace, independent of archive compression.
        with (self.store / "generation-4/catalog.json").open("ab") as catalog:
            catalog.write(b" " * 1024 * 1024)
        before = release.storage_report(self.base, self.store,
                                        changes={"max_store_mib": 1, "warn_free_mib": 0})
        self.assertEqual(before["status"], "limit")
        self.assertEqual(self.once(status=1)["storage"]["status"], "limit")
        result = self.once("--gc", "apply", "--keep", "0")
        self.assertEqual(result["gc"]["removed"], list(range(1, 8)))
        self.assertEqual(result["storage"]["status"], "ok")
        self.assertEqual(result["storage"]["store_bytes"], before["store_bytes"] - result["gc"]["bytes"])
        self.assertEqual(result["storage"]["generation_count"], 1)

    def test_worker_collects_expired_history_across_multiple_renewals(self):
        for channel in ("development", "testing"):
            (self.store / channel).unlink()
        stable = self.store / "stable"
        original = contents(stable / "pool")
        staged = contents(self.store / "generation-2")
        results = self.worker("--gc", "apply", "--gc-every-minutes", "720", "--keep", "0",
                              "--grace-hours", "12", interval=360, passes=10, start=self.issued)
        renewed = [(i * 6, r["stable"]["generation"]) for i, r in enumerate(results)
                   if r["stable"]["status"] == "renewed"]
        self.assertEqual(renewed, [(18, 8), (36, 9), (54, 10)])
        removed = [(i * 6, r["gc"]["removed"]) for i, r in enumerate(results)
                   if r["gc"]["status"] == "applied"]
        self.assertEqual(removed, [(0, []), (12, []), (24, []), (36, [1, 3, 4, 5, 6, 7]), (48, [])])
        self.assertEqual(contents(stable / "pool"), original)
        self.assertEqual(contents(self.store / "generation-2"), staged)
        with at(self.issued + timedelta(hours=54)):
            self.assertEqual(release.check_channel(self.base, "stable")["generation"], 10)

    def test_worker_retries_interrupted_removal_then_waits(self):
        self.activate()
        remove = release.remove_generation

        def interrupt(path, trash, files, directories):
            if path != trash:
                path.rename(trash)
                raise OSError("interrupted")
            remove(path, trash, files, directories)

        with patch.object(release, "remove_generation", interrupt):
            results = self.worker("--gc", "apply", "--keep", "6", "--gc-every-minutes", "120")
        self.assertEqual([r["gc"]["status"] for r in results],
                         ["error", "applied", "skipped", "applied", "skipped"])
        self.assertEqual(results[1]["gc"]["pending"], [1])
        self.assertEqual(results[1]["gc"]["removed"], [1])
        self.assertEqual(results[2]["gc"]["reason"], "not-due")
        self.assertEqual(results[3]["gc"]["removed"], [])
        self.assertEqual(self.gc()["pending"], [])

    def test_invalid_worker_flags_stop_before_renewal(self):
        argv = ["release.py", "--base", str(self.base), "renew-due"]
        for options in (["--keep", "0"], ["--gc", "apply", "--pin", "0"],
                        ["--gc", "preview", "--grace-hours", "-1"],
                        ["--gc", "apply", "--gc-every-minutes", "60"],
                        ["--every-minutes", "60", "--gc-every-minutes", "120"],
                        ["--gc", "apply", "--every-minutes", "60", "--gc-every-minutes", "30"]):
            with self.subTest(options=options), patch.object(sys, "argv", argv + options), \
                    redirect_stderr(io.StringIO()), patch.object(release, "renew_due") as renew:
                with self.assertRaises(SystemExit) as error:
                    release.main()
                self.assertEqual(error.exception.code, 2)
                renew.assert_not_called()

    def test_preview_apply_and_publish(self):
        before = contents(self.base)
        options = ["--keep", "1", "--pin", "5"]
        plan = self.cli(*options)
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["removed"], [])
        self.assertEqual(plan["candidates"], [4])
        self.assertEqual({item["generation"]: item["reasons"] for item in plan["retained"]},
                         {1: ["stable"], 2: ["publisher"], 3: ["testing"],
                          5: ["pinned"], 6: ["recent"], 7: ["development"]})
        self.assertEqual(contents(self.base), before)
        removed = Path("releases/generation-4")
        expected = {p: value for p, value in before.items() if not p.is_relative_to(removed)}
        self.assertEqual(plan["bytes"], sum(len(value) for p, value in before.items()
                                            if p.is_relative_to(removed) and isinstance(value, bytes)))
        self.assertEqual(self.cli(*options, "--apply")["removed"], [4])
        self.assertEqual(self.cli(*options, "--apply")["removed"], [])
        self.assertEqual(contents(self.base), expected)
        repo.publish(self.base, [])
        self.assertEqual(release.release(self.base, self.store, "stage")["generation"], 8)
        release.release(self.base, self.store, "promote", 8, "stable")
        self.assertEqual(release.check_channel(self.base, "stable")["generation"], 8)

    def test_expiry_grace_and_count(self):
        self.assertEqual(self.gc()["candidates"], [])
        with at(self.issued + timedelta(hours=23)):
            self.assertEqual(self.gc(keep=0, grace_hours=0)["candidates"], [])
        with at(self.issued + timedelta(hours=36)):
            self.assertEqual(self.gc(keep=0)["candidates"], [])
            self.assertEqual(self.gc(keep=0, grace_hours=12)["candidates"], [4, 5, 6])
        with self.assertRaisesRegex(ValueError, "expired timestamp"):
            release.release(self.base, self.store, "check", 4)
        self.assertEqual(self.gc(keep=0, pins=iter([4, 6]), apply=True)["removed"], [5])

    def test_system_store_rotation_and_shared_channels(self):
        base = self.base / "system"
        store = self.base / "custom-store"
        with at(self.issued):
            repo.initialize(base, system=True)
            repo.publish(base, [repo.hello(base, 1)])
            release.release(base, store, "stage")
            repo.publish(base, [], rotate=True)
            release.release(base, store, "stage")
            for name in ("testing", "stable"):
                release.release(base, store, "promote", 2, name)
        repo.publish(base, [])
        release.release(base, store, "stage")
        with self.assertRaisesRegex(ValueError, "different mirror"):
            release.collect(self.base, store, keep=0, apply=True)
        report = release.collect(base, store, keep=0, apply=True)
        self.assertEqual(report["removed"], [1])
        self.assertEqual(report["retained"][0]["reasons"], ["testing", "stable"])
        self.assertEqual(release.release(base, store, "check", 3)["root_version"], 2)
        self.assertEqual(self.gc(keep=0)["candidates"], [4, 5, 6])

    def test_bad_inputs_do_not_modify_store(self):
        before = contents(self.base)
        for kwargs in (dict(keep=-1), dict(grace_hours=-1), dict(pins=[9])):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.gc(apply=True, **kwargs)
        with self.assertRaisesRegex(ValueError, "boolean"):
            self.gc(keep=0, apply="false")
        other = self.base / "unknown"
        with self.assertRaisesRegex(ValueError, "initialized"):
            release.collect(self.base, other, apply=True)
        self.assertEqual(contents(self.base), before)

    def test_preflight_rejects_unmanaged_paths_and_dangling_channels(self):
        link = self.store / "stable"
        link.unlink()
        for target in ("generation-9/public", "../public"):
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                self.gc(keep=0, apply=True)
            link.unlink()
        link.symlink_to("generation-1/public")
        for name in ("generation-01", "generation-8", ".gc-2", "generation-6/public/notes"):
            extra = self.store / name
            extra.mkdir()
            with self.assertRaises(ValueError):
                self.gc(keep=0, apply=True)
            extra.rmdir()
        self.assertEqual(self.gc(keep=0)["candidates"], [4, 5, 6])

    def test_changed_channel_stops_removal(self):
        inventory = release.gc_inventory
        stable = self.store / "stable"

        def change_link(base, directory, generation, scope, pending):
            result = inventory(base, directory, generation, scope, pending)
            if generation == 7:
                stable.unlink()
                stable.symlink_to("generation-4/public")
            return result

        with patch.object(release, "gc_inventory", change_link), self.assertRaisesRegex(ValueError, "channel changed"):
            self.gc(keep=0, apply=True)
        self.assertTrue(stable.is_dir())
        self.assertEqual(self.gc(keep=0)["candidates"], [1, 5, 6])

    def test_damaged_later_release_blocks_entire_pass(self):
        archive, = (self.store / "generation-6/public/pool").iterdir()
        saved = self.base / "unrelated"
        archive.rename(saved)
        archive.symlink_to(saved)
        with self.assertRaisesRegex(ValueError, "unsafe release file"):
            self.gc(keep=0, apply=True)
        archive.unlink()
        saved.rename(archive)
        data = archive.read_bytes()
        archive.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "immutable archive"):
            self.gc(keep=0, apply=True)
        self.assertTrue((self.store / "generation-4").is_dir())

    def test_interrupted_removal_resumes_only_approved_tree(self):
        unlink = Path.unlink

        def interrupt(path, *args, **kwargs):
            if path.name == "timestamp.json":
                raise OSError("interrupted")
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", interrupt), self.assertRaisesRegex(OSError, "interrupted"):
            self.gc(keep=2, apply=True)
        pending, = self.store.glob(".gc-*")
        self.assertEqual(self.gc()["pending"], [4])
        extra = pending / "public/notes"
        extra.touch()
        with self.assertRaises(ValueError):
            self.gc(apply=True)
        extra.unlink()
        catalog = pending / "catalog.json"
        original = catalog.read_bytes()
        catalog.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "catalog changed"):
            self.gc(apply=True)
        catalog.write_bytes(original)
        self.assertEqual(self.gc(apply=True)["removed"], [4])
        self.assertFalse(pending.exists())
        self.assertEqual(self.gc(keep=0)["candidates"], [5, 6])

    def test_resume_after_last_file_is_removed(self):
        rmdir = Path.rmdir

        def interrupt(path):
            if path.name.startswith(".gc-"):
                raise OSError("interrupted")
            return rmdir(path)

        with patch.object(Path, "rmdir", interrupt), self.assertRaisesRegex(OSError, "interrupted"):
            self.gc(keep=2, apply=True)
        self.assertEqual(self.gc()["bytes"], 0)
        self.assertEqual(self.gc(apply=True)["removed"], [4])
        self.assertEqual(self.gc()["pending"], [])
