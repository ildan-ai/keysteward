"""Builds the pure wheel and the sdist so the same source gives the same bytes anywhere.

The one fixed time every release file carries is the integer in the SOURCE_DATE_EPOCH
file at the repository root. It is a constant on purpose: the release is built from a
history whose commit times differ from any other clone's, so no commit time can be the
source. setuptools honors the variable for the wheel but not for the sdist, and neither
fixes file modes, so each finished file is rewritten with sorted members, that time,
no owner and the modes 0644 and 0755. The same rewrite serves the Linux wheel.

The bytes also depend on the setuptools release and on the zlib the interpreter uses,
so a hash is reproduced with the versions the release builds with (README).

usage: build_dist.py --outdir DIR [--no-isolation]
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
# The zip format cannot record a time before this one.
ZIP_FLOOR = 315532800


def source_date_epoch() -> int:
    return int((ROOT / "SOURCE_DATE_EPOCH").read_text().strip())


def fixed_mode(mode: int) -> int:
    return 0o755 if mode & 0o111 else 0o644


def normalize_wheel(path: Path, epoch: int) -> None:
    """Rewrite a wheel: sorted members (RECORD last), one time, fixed modes."""
    stamp = time.gmtime(max(epoch, ZIP_FLOOR))[:6]
    with zipfile.ZipFile(path) as source:
        members = [
            (info.filename, fixed_mode(info.external_attr >> 16), source.read(info))
            for info in source.infolist()
        ]
    members.sort(key=lambda m: (m[0].endswith(".dist-info/RECORD"), m[0]))
    scratch = path.with_name(path.name + ".tmp")
    with zipfile.ZipFile(scratch, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name, mode, data in members:
            info = zipfile.ZipInfo(name, stamp)
            info.create_system = 3
            # The file type bits stay: pip marks a file executable only when it is
            # a regular file with an execute bit.
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            out.writestr(info, data, compresslevel=9)
    scratch.replace(path)


def normalize_sdist(path: Path, epoch: int) -> None:
    """Rewrite an sdist: sorted members, one time, no owner, fixed modes, and a gzip
    header with that time and no file name."""
    with tarfile.open(path, "r:gz") as source:
        members = sorted(source.getmembers(), key=lambda m: m.name)
        payload = {
            m.name: source.extractfile(m).read()  # type: ignore[union-attr]
            for m in members
            if m.isfile()
        }
    raw = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch
    ) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as out:
            for member in members:
                member.mtime = epoch
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                member.mode = fixed_mode(member.mode)
                member.pax_headers = {}
                data = payload.get(member.name)
                out.addfile(member, io.BytesIO(data) if data is not None else None)
    path.write_bytes(raw.getvalue())


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--no-isolation", action="store_true")
    args = parser.parse_args(argv)
    epoch = source_date_epoch()
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    outdir = Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        command = [sys.executable, "-m", "build", "--outdir", scratch, str(ROOT)]
        if args.no_isolation:
            command.append("--no-isolation")
        subprocess.run(command, check=True, env=env)
        for built in sorted(Path(scratch).iterdir()):
            if built.suffix == ".whl":
                normalize_wheel(built, epoch)
            else:
                normalize_sdist(built, epoch)
            (outdir / built.name).write_bytes(built.read_bytes())
            print(f"wrote {outdir / built.name}")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
