"""Checks the pointer release before it is uploaded and after it is installed.

usage: check_dist.py dist --dist DIR --tag TAG
       check_dist.py installed --venv DIR
       check_dist.py print {project,version}

`dist` refuses anything but the two files the pointer build makes: a wheel that holds
only its own metadata, and an sdist that holds no module. It refuses a dependency, a
script, a file of the new project and a tag that is not this version's pointer tag.
`installed` runs inside a fresh environment's own interpreter and refuses an install
that leaves a file beside the metadata or an importable `keysteward`. `print` gives
the project name or the version, so a workflow never spells the name itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
PROJECT = "ildan-keysteward"
NEW_PROJECT = "keysteward"
TAG_PREFIX = "v-pointer-"
METADATA_FILES = {"METADATA", "WHEEL", "RECORD", "top_level.txt", "licenses/LICENSE"}
REQUIREMENT_FIELDS = (
    "requires-dist",
    "requires",
    "requires-external",
    "provides-extra",
    "provides-dist",
    "provides",
    "obsoletes-dist",
    "obsoletes",
)
CODE_SUFFIXES = (".py", ".pyc", ".pth", ".so", ".pyd")
# Every member of the sdist, by exact name. The build makes these and nothing else, so
# a file of any other kind, code or not, is refused by name.
SETUP_CFG_LINES = ("[egg_info]", "tag_build =", "tag_date = 0")
SDIST_FILES = (
    "LICENSE",
    "PKG-INFO",
    "README.md",
    "pyproject.toml",
    "setup.cfg",
    "ildan_keysteward.egg-info",
    "ildan_keysteward.egg-info/PKG-INFO",
    "ildan_keysteward.egg-info/SOURCES.txt",
    "ildan_keysteward.egg-info/dependency_links.txt",
    "ildan_keysteward.egg-info/top_level.txt",
)


def version() -> str:
    with (HERE / "pyproject.toml").open("rb") as handle:
        value = tomllib.load(handle)["project"]["version"]
    return str(value)


def stem() -> str:
    return PROJECT.replace("-", "_") + "-" + version()


def requirement_lines(metadata: str) -> List[str]:
    """Header lines that name a requirement. Field names are mail-header names, so the
    case of a name does not matter; a folded (indented) line belongs to the one above."""
    header = metadata.split("\n\n", 1)[0]
    return [
        ln
        for ln in header.splitlines()
        if not ln[:1].isspace()
        and ln.partition(":")[0].strip().lower() in REQUIREMENT_FIELDS
    ]


def check_metadata(label: str, metadata: str) -> List[str]:
    found = []
    if f"\nName: {PROJECT}\n" not in "\n" + metadata:
        found.append(f"{label}: the metadata does not name {PROJECT}")
    if f"\nVersion: {version()}\n" not in "\n" + metadata:
        found.append(f"{label}: the metadata does not say version {version()}")
    for line in requirement_lines(metadata):
        found.append(
            f"{label}: the metadata declares a requirement ({line}); {line.split(':')[0]} is refused"
        )
    return found


def check_wheel(path: Path) -> List[str]:
    found: List[str] = []
    folder = stem() + ".dist-info/"
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        outside = [n for n in names if not n.startswith(folder)]
        if outside:
            found.append(
                f"{path.name}: the wheel holds files outside its metadata folder: {outside}"
            )
        inside = [n[len(folder) :] for n in names if n.startswith(folder)]
        for name in inside:
            if name == "entry_points.txt":
                found.append(
                    f"{path.name}: the wheel holds entry_points.txt, a script or plugin"
                )
            elif name not in METADATA_FILES:
                found.append(
                    f"{path.name}: unexpected file {name} in the metadata folder"
                )
        for name in names:
            if name.endswith(CODE_SUFFIXES):
                found.append(f"{path.name}: the wheel holds code ({name})")
        if folder + "METADATA" in names:
            found += check_metadata(
                path.name, archive.read(folder + "METADATA").decode()
            )
        else:
            found.append(f"{path.name}: no METADATA")
        if folder + "WHEEL" in names:
            wheel = archive.read(folder + "WHEEL").decode()
            if "Root-Is-Purelib: true" not in wheel or "Tag: py3-none-any" not in wheel:
                found.append(f"{path.name}: the wheel is not a pure py3-none-any wheel")
    return found


def check_sdist(path: Path) -> List[str]:
    found: List[str] = []
    top = stem() + "/"
    with tarfile.open(path) as archive:
        allowed = {top.rstrip("/")} | {top + name for name in SDIST_FILES}
        for name in archive.getnames():
            if name not in allowed:
                found.append(
                    f"{path.name}: the sdist holds {name}, which the build does not make"
                )
        # The build settings and the pages are the files of this folder, byte for byte,
        # so an sdist cannot carry another build requirement or backend.
        for name in ("pyproject.toml", "README.md", "LICENSE"):
            member = archive.extractfile(top + name)
            if member is None or member.read() != (HERE / name).read_bytes():
                found.append(f"{path.name}: {name} is not the file in pointer/")
        config = archive.extractfile(top + "setup.cfg")
        if config is not None:
            extra = [
                ln.strip()
                for ln in config.read().decode().splitlines()
                if ln.strip() and ln.strip() not in SETUP_CFG_LINES
            ]
            if extra:
                found.append(
                    f"{path.name}: setup.cfg holds more than its tag lines: {extra}"
                )
        # Both metadata files are read: the outer one and the copy in the egg-info folder.
        for name in ("PKG-INFO", "ildan_keysteward.egg-info/PKG-INFO"):
            info = archive.extractfile(top + name)
            if info is None:
                found.append(f"{path.name}: no {name}")
            else:
                found += check_metadata(path.name, info.read().decode())
    return found


def check_dist(directory: Path, tag: str) -> List[str]:
    found: List[str] = []
    expected = {stem() + "-py3-none-any.whl", stem() + ".tar.gz"}
    present = {p.name for p in directory.iterdir()} if directory.is_dir() else set()
    for name in sorted(present - expected):
        found.append(
            f"unexpected file {name}: the pointer build makes {sorted(expected)} and nothing else"
        )
    for name in sorted(expected - present):
        found.append(f"missing file {name}")
    if tag != TAG_PREFIX + version():
        found.append(f"the tag '{tag}' is not {TAG_PREFIX}{version()}")
    if not found:
        found += check_wheel(directory / (stem() + "-py3-none-any.whl"))
        found += check_sdist(directory / (stem() + ".tar.gz"))
    return found


PROBE = """
import importlib.metadata as m, importlib.util as u, json
d = m.distribution({project!r})
print(json.dumps({{
    "version": d.version,
    "requires": d.requires,
    "files": sorted(str(f) for f in (d.files or [])),
    "module": u.find_spec({new!r}) is not None,
}}))
"""


def check_installed(venv: Path) -> List[str]:
    python = venv / "bin" / "python"
    if not python.exists():
        python = venv / "Scripts" / "python.exe"
    done = subprocess.run(
        [str(python), "-I", "-c", PROBE.format(project=PROJECT, new=NEW_PROJECT)],
        capture_output=True,
        text=True,
    )
    if done.returncode != 0:
        return [
            f"the installed project could not be read: {done.stderr.strip()[-300:]}"
        ]
    seen = json.loads(done.stdout)
    found: List[str] = []
    if seen["version"] != version():
        found.append(f"the installed version is {seen['version']}, not {version()}")
    if seen["requires"]:
        found.append(f"the installed project requires {seen['requires']}")
    folder = stem() + ".dist-info/"
    stray = [f for f in seen["files"] if not f.replace("\\", "/").startswith(folder)]
    if stray:
        found.append(f"the install left files beside the metadata: {stray}")
    if seen["module"]:
        found.append(f"the environment can still import {NEW_PROJECT}")
    return found


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    one = sub.add_parser("dist")
    one.add_argument("--dist", required=True)
    one.add_argument("--tag", required=True)
    two = sub.add_parser("installed")
    two.add_argument("--venv", required=True)
    three = sub.add_parser("print")
    three.add_argument("what", choices=["project", "version"])
    args = parser.parse_args(argv)
    if args.mode == "print":
        print(PROJECT if args.what == "project" else version())
        return 0
    if args.mode == "dist":
        found = check_dist(Path(args.dist), args.tag)
    else:
        found = check_installed(Path(args.venv))
    for line in found:
        print(f"refused: {line}")
    if found:
        return 1
    if args.mode == "dist":
        for path in sorted(Path(args.dist).iterdir()):
            print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    print(f"ok: {args.mode}")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
