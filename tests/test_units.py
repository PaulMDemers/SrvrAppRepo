"""Run the same conversion code as the desktop app and publish its native bundle."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import repo


class UnitsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tool = Path(tmp.name) / "units"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-DUNITS_CLI_ONLY",
                        repo.HERE / "packages/units/units.c", "-o", cls.tool], check=True)

    def test_convert(self):
        for args, result in [
            ("-40 C F", "-40 F"), ("0 F C", "-17.777778 C"), ("32 F C", "0 C"),
            ("10 in cm", "25.4 cm"), ("-2.54 cm in", "-1 in"),
            ("1 mi km", "1.609344 km"), ("1.609344 km mi", "1 mi"),
            ("1 lb kg", "0.453592 kg"), ("999999.999999 kg lb", "2204622.621847 lb"),
            (".5 GiB MiB", "512 MiB"), ("-.000512 MiB GiB", "-0.000001 GiB"),
            ("-.000001 MiB GiB", "0 GiB"),
        ]:
            with self.subTest(args=args):
                self.assertEqual(subprocess.check_output([self.tool, "--convert", *args.split()],
                                                         text=True).strip(), result)

    def test_reject_invalid_input(self):
        for bad in ["", " ", "1.2.", ".", "-", "1e6", "1000000", "9" * 300, "1.0000001"]:
            with self.subTest(bad=bad):
                self.assertEqual(subprocess.run([self.tool, "--convert", bad, "C", "F"],
                                                capture_output=True).returncode, 2)
        self.assertEqual(subprocess.run([self.tool, "--convert", "1", "C", "in"],
                                        capture_output=True).returncode, 2)

    def test_real_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo.initialize(base)
            repo.publish(base, [repo.build_app(base, "units", 1)])
            catalog = repo.read_catalog(base / "private")
            self.assertEqual(list(catalog["packages"]), ["org.srvrtools.units"])
            self.assertEqual(catalog["packages"]["org.srvrtools.units"]["info"]["custom"]["revision"], 1)
