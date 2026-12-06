"""Release builds are byte for byte reproducible: one SHA-256 per file, anyone can check it."""

import hashlib
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Dict

import pytest

REPO = Path(__file__).resolve().parent.parent
ARCHES = ("x86_64", "aarch64")
SKIP = shutil.ignore_patterns(
    ".git",
    "dist",
    "build",
    "*.egg-info",
    "__pycache__",
    ".venv",
    "_native",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
)


def fresh_tree(parent: Path, later: bool) -> Path:
    """A copy of the source in a new directory. The second copy has other file times
    and other file modes, the way a different machine's checkout would."""
    tree = parent / "tree"
    shutil.copytree(REPO, tree, ignore=SKIP)
    if later:
        for path in tree.rglob("*"):
            if path.is_file():
                executable = os.access(path, os.X_OK)
                path.chmod(0o700 if executable else 0o600)
                os.utime(path, (1_500_000_000, 1_500_000_000))
    return tree


def build_everything(tree: Path, out: Path, binary: Path) -> Dict[str, str]:
    """Build the release files the way the release builds them; map name to SHA-256."""
    out.mkdir()
    env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
    built = subprocess.run(
        [
            sys.executable,
            str(tree / "tools" / "build_dist.py"),
            "--outdir",
            str(out),
            "--no-isolation",
        ],
        cwd=tree,
        env=env,
        capture_output=True,
        text=True,
    )
    assert built.returncode == 0, built.stderr[-2000:]
    for arch in ARCHES:
        linux = subprocess.run(
            [
                sys.executable,
                str(tree / "tools" / "build_linux_wheel.py"),
                "--binary",
                str(binary),
                "--arch",
                arch,
                "--out",
                str(out),
                "--no-isolation",
            ],
            cwd=tree,
            env=env,
            capture_output=True,
            text=True,
        )
        assert linux.returncode == 0, linux.stderr[-2000:]
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(out.iterdir())
    }


@pytest.mark.skipif(
    sys.platform == "win32", reason="file modes are not carried on Windows"
)
def test_two_builds_in_fresh_directories_give_the_same_sha256(tmp_path):
    binary = tmp_path / "ks-launch"
    # Packaging does not run the file, so fixed bytes stand in for a launcher.
    binary.write_bytes(b"\x7fELF stand-in for a launcher\n")
    first = build_everything(
        fresh_tree(tmp_path / "a", later=False), tmp_path / "out-a", binary
    )
    # The wall clock must tick between the builds, or a build that embeds the time of
    # day in whole seconds would still agree with itself.
    time.sleep(2)
    second = build_everything(
        fresh_tree(tmp_path / "b", later=True), tmp_path / "out-b", binary
    )
    assert len(first) == 4, sorted(first)
    assert first == second


def test_a_rewritten_wheel_keeps_the_file_type_pip_needs_to_mark_a_file_executable(
    tmp_path,
):
    spec = importlib.util.spec_from_file_location(
        "build_dist", REPO / "tools" / "build_dist.py"
    )
    assert spec is not None and spec.loader is not None
    build_dist = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build_dist)
    wheel = tmp_path / "w.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, mode in (("pkg/run", 0o755), ("pkg/data", 0o600)):
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(info, b"x")
    build_dist.normalize_wheel(wheel, 1_767_225_600)
    with zipfile.ZipFile(wheel) as archive:
        modes = {i.filename: i.external_attr >> 16 for i in archive.infolist()}
    # pip's rule: a regular file with any execute bit gets the execute bits.
    assert stat.S_ISREG(modes["pkg/run"]) and modes["pkg/run"] & 0o111
    assert stat.S_ISREG(modes["pkg/data"]) and not modes["pkg/data"] & 0o111
