"""Builds a Linux platform wheel: the pure package plus the native launcher files.

The launcher is built first (native/build.sh) and handed in by path. The wheel is built
from a clean copy of the tree with the three native-side files placed under
src/keysteward/_native/, then retagged for the two libc families the static launcher
serves, then rewritten with the fixed time and modes of build_dist.py so the same
inputs give the same bytes. No setup.py and no build-time code runs in the install.

usage: build_linux_wheel.py --binary FILE --arch {x86_64,aarch64} --out DIR [--no-isolation]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

from build_dist import normalize_wheel, source_date_epoch

ROOT = Path(__file__).resolve().parent.parent
TAGS = {
    "x86_64": "manylinux2014_x86_64.musllinux_1_2_x86_64",
    "aarch64": "manylinux2014_aarch64.musllinux_1_2_aarch64",
}
SKIP = shutil.ignore_patterns(
    ".git", "dist", "build", "*.egg-info", "__pycache__", ".venv", "_native"
)


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--binary", required=True)
    parser.add_argument("--arch", required=True, choices=sorted(TAGS))
    parser.add_argument("--out", required=True)
    parser.add_argument("--no-isolation", action="store_true")
    args = parser.parse_args(argv)
    binary = Path(args.binary).read_bytes()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        tree = Path(scratch) / "tree"
        shutil.copytree(ROOT, tree, ignore=SKIP)
        native = tree / "src" / "keysteward" / "_native"
        native.mkdir()
        (native / "ks-launch").write_bytes(binary)
        (native / "ks-launch").chmod(0o755)
        digest = hashlib.sha256(binary).hexdigest()
        (native / "ks-launch.sha256").write_text(f"{digest}  ks-launch\n")
        shutil.copyfile(ROOT / "native" / "selfcheck.py", native / "selfcheck.py")
        built = Path(scratch) / "built"
        command = [sys.executable, "-m", "build", "--wheel", "--outdir", str(built)]
        if args.no_isolation:
            command.append("--no-isolation")
        epoch = source_date_epoch()
        env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
        subprocess.run(command, cwd=tree, check=True, env=env)
        (wheel,) = built.glob("*.whl")
        subprocess.run(
            [
                sys.executable,
                "-m",
                "wheel",
                "tags",
                "--platform-tag",
                TAGS[args.arch],
                "--remove",
                str(wheel),
            ],
            check=True,
            env=env,
        )
        for tagged in built.glob("*.whl"):
            normalize_wheel(tagged, epoch)
            shutil.copy2(tagged, out / tagged.name)
            print(f"wrote {out / tagged.name} (launcher sha256 {digest})")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
