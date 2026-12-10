"""Builds the pointer release: one empty wheel and one sdist, the same bytes anywhere.

It uses the time and the file rewrite of tools/build_dist.py, so the two files carry
one fixed time, sorted members and fixed modes, and a rebuild gives the same SHA-256.
Only the folder that is built differs: this one, not the repository root.

usage: build.py --outdir DIR [--no-isolation]
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def shared_rewrite():
    """The rewrite functions of tools/build_dist.py, loaded by path."""
    path = ROOT / "tools" / "build_dist.py"
    spec = importlib.util.spec_from_file_location("ks_build_dist", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot read {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--no-isolation", action="store_true")
    args = parser.parse_args(argv)
    shared = shared_rewrite()
    epoch = shared.source_date_epoch()
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    outdir = Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        command = [sys.executable, "-m", "build", "--outdir", scratch, str(HERE)]
        if args.no_isolation:
            command.append("--no-isolation")
        subprocess.run(command, check=True, env=env)
        for built in sorted(Path(scratch).iterdir()):
            if built.suffix == ".whl":
                shared.normalize_wheel(built, epoch)
            else:
                shared.normalize_sdist(built, epoch)
            (outdir / built.name).write_bytes(built.read_bytes())
            print(f"wrote {outdir / built.name}")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
