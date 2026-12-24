"""Package the native tree command for a SrvrOS system mirror."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import repo


def build(base, revision=1):
    base = Path(base).resolve()
    state = base / "private"
    if repo.read_catalog(state).get("scope") != "system":
        raise ValueError("tree requires a system publisher")
    if type(revision) is not int or not 1 <= revision <= 2147483647:
        raise ValueError("invalid tree revision")
    recipe = json.loads((repo.HERE / "packages/tree/recipe.json").read_bytes())
    recipe["revision"] = revision
    archive = base / f"tree-{recipe['version']}-{revision}.srvpkg"
    with tempfile.TemporaryDirectory(dir=base) as work:
        payload = Path(work) / "payload"
        binary = payload / "bin/tree"
        binary.parent.mkdir(parents=True)
        shutil.copyfile(repo.OS / "build/srvrapprepo/tree.elf", binary)
        with binary.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("expected the cross-built tree ELF")
        binary.chmod(0o755)
        subprocess.run([sys.executable, repo.OS / "tools/pack_runtime_elf.py", binary.parent], check=True)
        source = Path(work) / "recipe.json"
        source.write_text(json.dumps(recipe))
        repo.package_tool("pack", source, payload, "-o", archive, "--sign-key", state / "publisher.pem")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=repo.HERE / "build/system")
    parser.add_argument("--revision", type=int, default=1)
    args = parser.parse_args()
    try:
        print(build(args.base, args.revision))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"tree: {error}")
