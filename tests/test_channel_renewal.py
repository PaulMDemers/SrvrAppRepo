"""Renew previously promoted releases using disposable profile and system publishers."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import audit
import mirror_check
import release
import repo


def aging():
    return datetime.now(timezone.utc) - timedelta(hours=20)


def files(path):
    return {p.relative_to(path): p.read_bytes() for p in path.rglob("*") if p.is_file()}


class ChannelRenewalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.state = self.base / "private"
        self.store = self.base / "releases"

    def promote(self, channel):
        staged = release.release(self.base, self.store, "stage")
        release.release(self.base, self.store, "promote", staged["generation"], channel)
        return self.store / channel

    def renew(self, channel="stable", **kwargs):
        return release.release(self.base, self.store, "renew", channel=channel, **kwargs)

    def run_due(self, *args, status=0):
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base, "renew-due", *args]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_automatic_renewal_keeps_stable_selection(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)], aging(), delegate=["example.hello"])
        stable = self.promote("stable")
        before = files(stable)
        repo.publish(self.base, [repo.hello(self.base, 2)])
        development = self.promote("development")
        current = files(development)
        working = files(self.base / "public")
        self.assertNotEqual(files(development / "pool"), files(stable / "pool"))
        self.assertEqual(self.run_due("--within-hours", "2")["stable"]["status"], "fresh")
        result = self.run_due()
        self.assertEqual(result["development"]["status"], "fresh")
        self.assertEqual(result["testing"]["status"], "unconfigured")
        self.assertEqual(result["stable"]["status"], "renewed")
        self.assertEqual(result["stable"]["generation"], 3)
        self.assertEqual(files(development), current)
        self.assertEqual(files(self.base / "public"), working)
        self.assertEqual(files(self.store / "generation-1/public"), before)
        self.assertEqual(files(stable / "pool"), files(self.store / "generation-1/public/pool"))
        self.assertFalse(next((stable / "pool").iterdir()).samefile(
            next((self.store / "generation-1/public/pool").iterdir())))
        for name in ("timestamp", "snapshot", "targets", "extras"):
            data = (stable / "metadata" / (name + ".json")).read_bytes()
            self.assertEqual(repo.Metadata.from_bytes(data).signed.version, 3)
        audit.audit(stable, self.state / "root.json", self.state / "publisher.hex",
                    minimum_generation=3, minimum_hours=16)
        self.assertEqual(self.run_due()["stable"]["status"], "fresh")
        self.assertEqual(release.release(self.base, self.store, "stage")["generation"], 2)
        repo.check(self.base)
        repo.publish(self.base, [])
        self.assertEqual(repo.read_catalog(self.state)["version"], 4)
        self.assertEqual(release.channel_generation(stable), 3)

    def test_promote_reviewed_selection_after_development_moves_on(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        stable = self.promote("stable")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        testing = self.promote("testing")
        repo.publish(self.base, [repo.hello(self.base, 3)])
        development = self.promote("development")
        reviewed, latest = files(testing), files(development)
        self.assertEqual(self.renew()["generation"], 4)
        with self.assertRaisesRegex(ValueError, "current publisher generation"):
            release.release(self.base, self.store, "promote", 2, "stable")
        with self.assertRaisesRegex(ValueError, "source channel changed"):
            release.release(self.base, self.store, "promote", 2, "stable", from_channel="development")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            release.release(self.base, self.store, "promote", 4, "testing", from_channel="stable")
        self.assertEqual(release.channel_generation(stable), 4)
        command = [sys.executable, repo.HERE / "release.py", "--base", self.base,
                   "promote", "2", "stable", "--from-channel", "testing"]
        result = json.loads(subprocess.check_output(command, timeout=60))
        self.assertEqual(result["source_channel"], "testing")
        self.assertEqual(result["source_generation"], 2)
        self.assertEqual(result["generation"], 5)
        self.assertEqual(files(stable / "pool"), files(testing / "pool"))
        self.assertEqual(files(testing), reviewed)
        self.assertEqual(files(development), latest)
        self.assertEqual(release.check_channel(self.base, "stable")["generation"], 5)

    def test_reservations_are_shared_across_stores(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        stable = self.promote("stable")
        other = self.base / "other"
        release.release(self.base, other, "stage")
        release.release(self.base, other, "promote", 1, "testing")
        self.assertEqual(self.renew()["generation"], 2)
        result = release.release(self.base, other, "renew", channel="testing")
        self.assertEqual(result["generation"], 3)
        self.assertEqual(release.channel_generation(stable), 2)
        repo.publish(self.base, [])
        self.assertEqual(repo.read_catalog(self.state)["version"], 4)

    def test_isolated_failure_and_system_renewal(self):
        repo.initialize(self.base, system=True)
        repo.publish(self.base, [repo.hello(self.base, 1)], aging())
        stable = self.promote("stable")
        repo.publish(self.base, [repo.hello(self.base, 2)], aging())
        development = self.promote("development")
        origin = "https://system.example.org"
        config = repo.system_config(self.base, origin, channel="stable")
        self.assertEqual(config.read_text().splitlines()[1], "1")
        archive, = (development / "pool").iterdir()
        archive.write_bytes(b"broken")
        result = self.run_due(status=1)
        self.assertEqual(result["development"]["status"], "error")
        self.assertEqual(release.channel_generation(development), 2)
        self.assertEqual(result["stable"]["status"], "renewed")
        audit.audit(stable, self.state / "root.json", self.state / "publisher.pub",
                    scope="system", minimum_generation=3, minimum_hours=16)
        subprocess.run([sys.executable, repo.HERE / "repo.py", "--base", self.base,
                        "system-config", origin, "--channel", "stable"], check=True, timeout=30)
        self.assertEqual(config.read_text().splitlines()[1], "3")

    def test_foreground_timer_spans_working_catalog_expiry(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        stable = self.promote("stable")
        original = files(stable / "pool")
        repo.publish(self.base, [repo.hello(self.base, 2)])
        clock = datetime.now(timezone.utc)

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock.astimezone(tz)

        def advance(seconds):
            nonlocal clock
            self.assertEqual(seconds, 6 * 3600)
            clock += timedelta(seconds=seconds)
            if clock > end:
                raise KeyboardInterrupt

        end = clock + timedelta(hours=54)
        output = io.StringIO()
        argv = ["release.py", "--base", str(self.base), "renew-due", "--every-minutes", "360"]
        with patch.object(repo, "datetime", Clock), patch.object(release, "datetime", Clock), \
                patch.object(mirror_check, "datetime", Clock), patch.object(sys, "argv", argv), \
                patch.object(release.time, "sleep", advance), redirect_stdout(output):
            with self.assertRaises(KeyboardInterrupt):
                release.main()
            with self.assertRaisesRegex(ValueError, "expired timestamp"):
                repo.check(self.base)
            self.assertEqual(release.check_channel(self.base, "stable")["generation"], 5)
            clock += timedelta(days=2)
            with self.assertRaisesRegex(ValueError, "expired timestamp"):
                self.renew()
        ticks = [json.loads(line)["stable"] for line in output.getvalue().splitlines()]
        self.assertEqual(len(ticks), 10)
        self.assertEqual([t["generation"] for t in ticks if t["status"] == "renewed"], [3, 4, 5])
        self.assertEqual(files(stable / "pool"), original)

    def test_external_signer_is_never_replaced(self):
        repo.initialize(self.base)
        signer = self.base / "offline"
        repo.extras_init(signer, self.state / "publisher.pub")
        first = repo.hello(self.base, 1)
        repo.publish(self.base, [first], delegate=["example.hello"], extras_key=signer / "extras.pub",
                     extras_metadata=repo.sign_extras(signer, 1, [first]))
        link = self.promote("stable")
        with self.assertRaisesRegex(ValueError, "external extras"):
            self.renew()
        self.assertEqual(release.channel_generation(link), 1)
        self.assertFalse((self.state / "extras.pem").exists())

    def test_interruption_skips_reserved_generation(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        link = self.promote("stable")
        with patch.object(release, "switch_channel", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.renew()
        self.assertEqual(release.channel_generation(link), 1)
        repo.check(self.base)
        self.assertEqual(self.renew()["generation"], 3)
        self.assertEqual(release.release(self.base, self.store, "check", 2)["generation"], 2)
        repo.publish(self.base, [])
        self.assertEqual(repo.read_catalog(self.state)["version"], 4)

    def test_withdrawal_remains_effective_after_restoring_a_newer_release(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1), repo.build_app(self.base, "units", 1)])
        link = self.promote("stable")
        repo.publish(self.base, [], withdraw=["org.srvrtools.units"])
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            self.renew()
        repo.publish(self.base, [repo.build_app(self.base, "units", 2)])
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            self.renew()
        self.assertEqual(release.channel_generation(link), 1)

    def test_changed_authority_and_unsafe_link_stop_renewal(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        link = self.promote("stable")
        repo.publish(self.base, [], delegate=["example.hello"])
        with self.assertRaisesRegex(ValueError, "delegation changed"):
            self.renew()
        repo.publish(self.base, [], rotate=True)
        with self.assertRaisesRegex(ValueError, "root changed"):
            self.renew()
        self.assertEqual(release.channel_generation(link), 1)
        link.unlink()
        link.symlink_to("../private")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            self.renew()

    def test_no_reservation_on_failed_validation(self):
        repo.initialize(self.base)
        repo.publish(self.base, [repo.hello(self.base, 1)])
        link = self.promote("stable")
        state = files(self.state)
        with self.assertRaisesRegex(ValueError, "deployment window"):
            self.renew(minimum_hours=25)
        with self.assertRaisesRegex(ValueError, "promote"):
            self.renew("testing")
        self.assertEqual(files(self.state), state)
        self.assertEqual(release.channel_generation(link), 1)
        self.assertFalse((self.store / "generation-2").exists())
