"""Packaging the launcher: reproducible bytes, three wheel kinds, and what each holds."""

import hashlib
import shutil
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path
from typing import Dict

import pytest

from keysteward.peer import launch as plaunch
from test_launcher_native import interpreter_choice
from test_packaging import read_metadata, runtime_requirements

REPO = Path(__file__).resolve().parent.parent
BUILD = REPO / "native" / "build.sh"
NATIVE_SIDE = {
    "keysteward/_native/ks-launch",
    "keysteward/_native/ks-launch.sha256",
    "keysteward/_native/selfcheck.py",
}
TAGS = {
    "x86_64": "manylinux2014_x86_64.musllinux_1_2_x86_64",
    "aarch64": "manylinux2014_aarch64.musllinux_1_2_aarch64",
}
CAN_BUILD = sys.platform.startswith("linux") and shutil.which("gcc") is not None
needs_compiler = pytest.mark.skipif(
    not CAN_BUILD, reason="the static launcher builds on Linux with a C compiler"
)


def build_launcher(out: Path) -> Path:
    done = subprocess.run(["sh", str(BUILD), str(out)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return out


@pytest.fixture(scope="module")
def binary(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("bin") / "ks-launch"
    if CAN_BUILD:
        return build_launcher(out)
    # Packaging does not run the file, so any bytes stand in where it cannot be built.
    out.write_bytes(b"\x7fELF stand-in for a launcher built on Linux\n")
    return out


@pytest.fixture(scope="module")
def linux_wheels(binary, tmp_path_factory) -> Dict[str, Path]:
    """Both Linux wheels, built from the one binary the host made."""
    out = tmp_path_factory.mktemp("wheels")
    found: Dict[str, Path] = {}
    for arch in TAGS:
        done = subprocess.run(
            [
                sys.executable,
                str(REPO / "tools" / "build_linux_wheel.py"),
                "--binary",
                str(binary),
                "--arch",
                arch,
                "--out",
                str(out),
                "--no-isolation",
            ],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, done.stderr[-2000:]
        found[arch] = next(out.glob(f"*{arch}.whl"))
    return found


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@needs_compiler
def test_two_independent_builds_give_one_sha256(binary, tmp_path):
    second = build_launcher(tmp_path / "ks-launch")
    assert sha(binary.read_bytes()) == sha(second.read_bytes())


def test_each_linux_wheel_carries_the_tag_for_both_libc_families(linux_wheels):
    for arch, wheel in linux_wheels.items():
        assert wheel.name.endswith(f"-py3-none-{TAGS[arch]}.whl")


def test_a_linux_wheel_holds_exactly_the_three_native_side_files_at_the_right_mode(
    linux_wheels, binary
):
    for wheel in linux_wheels.values():
        with zipfile.ZipFile(wheel) as archive:
            native = {n for n in archive.namelist() if "_native" in n}
            assert native == NATIVE_SIDE
            mode = (
                archive.getinfo("keysteward/_native/ks-launch").external_attr >> 16
            ) & 0o777
            assert mode == 0o755
            shipped = archive.read("keysteward/_native/ks-launch")
            digest = archive.read("keysteward/_native/ks-launch.sha256").split()[0]
        assert shipped == binary.read_bytes()
        assert digest.decode() == sha(shipped)


def test_the_pure_wheel_and_the_sdist_hold_no_native_file(dist):
    with zipfile.ZipFile(dist["wheel"]) as archive:
        assert not [n for n in archive.namelist() if "/_native/" in "/" + n]
    with tarfile.open(dist["sdist"]) as archive:
        names = archive.getnames()
    assert not [n for n in names if "/_native/" in "/" + n]
    assert any(n.endswith("native/ks-launch.c") for n in names)
    assert any(n.endswith("native/build.sh") for n in names)


def test_no_wheel_declares_a_runtime_requirement(dist, linux_wheels):
    for wheel in (dist["wheel"], *linux_wheels.values()):
        assert runtime_requirements(read_metadata(wheel, "METADATA")) == []


def test_pip_picks_the_linux_wheel_on_linux_and_the_pure_wheel_elsewhere(
    dist, linux_wheels, tmp_path
):
    folder = tmp_path / "index"
    folder.mkdir()
    for wheel in (dist["wheel"], *linux_wheels.values()):
        shutil.copy(wheel, folder)
    cases = {
        "manylinux2014_x86_64": "x86_64",
        "manylinux2014_aarch64": "aarch64",
        "musllinux_1_2_x86_64": "x86_64",
        "macosx_11_0_arm64": None,
        "win_amd64": None,
    }
    for platform, arch in cases.items():
        target = tmp_path / f"target-{platform}"
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                "--only-binary=:all:",
                "--platform",
                platform,
                "--target",
                str(target),
                "--find-links",
                str(folder),
                "ildan-keysteward",
            ],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, (platform, done.stderr[-800:])
        has_native = (target / "keysteward" / "_native" / "ks-launch").exists()
        assert has_native == (arch is not None), platform


@needs_compiler
def test_a_fresh_environment_installs_the_wheel_and_the_check_passes_on_it(
    linux_wheels, tmp_path
):
    import platform

    machine = platform.machine()
    if machine not in linux_wheels:
        pytest.skip(f"no wheel built for {machine}")
    try:
        level = int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text())
    except (OSError, ValueError):
        level = -1
    if level < 2:
        pytest.skip("Yama ptrace_scope is below 2 here")
    env_dir = tmp_path / "venv"
    venv.create(env_dir, with_pip=True)
    python = env_dir / "bin" / "python"
    installed = subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            str(linux_wheels[machine]),
        ],
        capture_output=True,
        text=True,
    )
    assert installed.returncode == 0, installed.stderr[-800:]
    home = tmp_path / "home"
    home.mkdir()
    done = subprocess.run(
        [
            str(env_dir / "bin" / "keysteward"),
            "launcher",
            "install",
            "--python",
            interpreter_choice(),
        ],
        capture_output=True,
        text=True,
        env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "walk matched it" in done.stdout
    assert (home / ".local" / "bin" / plaunch.LAUNCHER_FILE).is_symlink()
