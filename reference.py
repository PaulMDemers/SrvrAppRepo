#!/usr/bin/env python3
"""Create isolated development mirrors and public client provisioning files."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import audit
import mirror_tls
import pack_tree
import release
import repo


def create(root, *, system_origin="https://10.0.2.2:9443"):
    # Claim a new directory before generating keys. Never reuse a publisher
    # or try to repair or overwrite an interrupted key generation.
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    # The package tools run from the sibling SrvrOS checkout. Anchor the
    # newly claimed directory here before passing any paths to them.
    root = root.resolve()
    reports = {}
    for scope in ("profile", "system"):
        base = root / scope
        private = base / "private"
        system = scope == "system"
        repo.initialize(base, system=system)
        mirror_tls.initialize(private / "tls")
        tools = [pack_tree.build(base)] if system else [
            repo.build_app(base, name, 1) for name in ("postcard", "units")]
        repo.publish(base, [repo.hello(base, 1), *tools], strict=True)
        store = base / "releases"
        release.release(base, store, "stage", minimum_hours=6)
        release.release(base, store, "promote", 1, "development", minimum_hours=6)

        public = root / "client" / scope
        public.mkdir(parents=True)
        files = {"ca.pem": private / "tls/ca.pem", "root.json": private / "root.json",
                 "publisher.hex": private / "publisher.hex"}
        if system:
            files["srvpkg-system.conf"] = repo.system_config(base, system_origin, channel="development")
            files["srvpkg-system.pub"] = private / "publisher.hex"
        for name, source in files.items():
            shutil.copyfile(source, public / name)
        report = audit.audit(store / "development", public / "root.json", public / "publisher.hex",
                             scope=scope, minimum_hours=6)
        report["client_files"] = {name: hashlib.sha256((public / name).read_bytes()).hexdigest()
                                  for name in sorted(files)}
        reports[scope] = report
    # Write this last so an interrupted build has no successful audit report.
    report_file = root / "verification.json"
    repo.replace(report_file, (json.dumps(reports, indent=2, sort_keys=True) + "\n").encode())
    return report_file


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, nargs="?", default=repo.HERE / "build/reference")
    args = parser.parse_args()
    try:
        result = create(args.destination)
    except FileExistsError as error:
        sys.exit(f"Refusing to replace {error.filename}. Choose a new reference directory.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"reference: {error}")
    print("Verified two independent development mirrors. Keep the signing directories private.")
    print(f"Public client files: {result.parent / 'client'}")
    print(f"Audit results and fingerprints: {result}")
