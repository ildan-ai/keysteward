"""Checks that every Linux wheel in a dist folder carries the launcher the builds agreed on.

    check_dist_launchers.py DIST LAUNCHERS

LAUNCHERS holds, for each architecture, the two independent builds as
`launcher-<arch>-a/ks-launch` and `launcher-<arch>-b/ks-launch`. The two must be the
same bytes, and the file inside the architecture's wheel must be those bytes, with
the digest file beside it and the mode 0755. The pure wheel and the sdist must hold no
native file. Exit status 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import List

ARCHITECTURES = ("x86_64", "aarch64")
NATIVE_SIDE = {
    "keysteward/_native/ks-launch",
    "keysteward/_native/ks-launch.sha256",
    "keysteward/_native/selfcheck.py",
}


DISTRIBUTION = "ildan_keysteward"


def wheel_name(arch: str, version: str) -> str:
    """The one Linux wheel name an architecture may have, for this version, with both tags."""
    return (
        f"{DISTRIBUTION}-{version}-py3-none-"
        f"manylinux2014_{arch}.musllinux_1_2_{arch}.whl"
    )


def release_version(dist: Path) -> List[str]:
    """The versions of the pure wheels in dist: exactly one is a release."""
    prefix, suffix = f"{DISTRIBUTION}-", "-py3-none-any.whl"
    return [
        wheel.name[len(prefix) : -len(suffix)]
        for wheel in dist.glob(f"{prefix}*{suffix}")
    ]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_architecture(
    dist: Path, launchers: Path, arch: str, version: str
) -> List[str]:
    problems: List[str] = []
    builds = [
        (launchers / f"launcher-{arch}-{replica}" / "ks-launch").read_bytes()
        for replica in ("a", "b")
    ]
    if builds[0] != builds[1]:
        return [f"{arch}: the two builds differ"]
    wheels = (
        [dist / wheel_name(arch, version)]
        if (dist / wheel_name(arch, version)).is_file()
        else []
    )
    if len(wheels) != 1:
        return [f"{arch}: expected one wheel, found {len(wheels)}"]
    with zipfile.ZipFile(wheels[0]) as archive:
        native = {n for n in archive.namelist() if "/_native/" in f"/{n}"}
        if native != NATIVE_SIDE:
            problems.append(f"{arch}: native-side files are {sorted(native)}")
            return problems
        shipped = archive.read("keysteward/_native/ks-launch")
        recorded = archive.read("keysteward/_native/ks-launch.sha256").split()[0]
        mode = (
            archive.getinfo("keysteward/_native/ks-launch").external_attr >> 16
        ) & 0o777
    if shipped != builds[0]:
        problems.append(f"{arch}: the launcher in the wheel is not the verified build")
    if recorded.decode() != sha(shipped):
        problems.append(f"{arch}: the digest file does not match the launcher")
    if mode != 0o755:
        problems.append(f"{arch}: the launcher mode is {oct(mode)}, not 0o755")
    return problems


def check_pure(dist: Path) -> List[str]:
    problems: List[str] = []
    versions = release_version(dist)
    expected = {f"{DISTRIBUTION}-{v}-py3-none-any.whl" for v in versions}
    for arch in ARCHITECTURES:
        expected |= {wheel_name(arch, v) for v in versions}
    for wheel in sorted(w for w in dist.glob("*.whl") if w.name not in expected):
        problems.append(f"{wheel.name} is not a wheel this release may hold")
    for wheel in dist.glob("*-py3-none-any.whl"):
        with zipfile.ZipFile(wheel) as archive:
            if any("/_native/" in f"/{n}" for n in archive.namelist()):
                problems.append(f"{wheel.name} holds a native file")
    for sdist in dist.glob("*.tar.gz"):
        with tarfile.open(sdist) as archive:
            if any("/_native/" in f"/{n}" for n in archive.getnames()):
                problems.append(f"{sdist.name} holds a native file")
    return problems


def run(argv: List[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    dist, launchers = Path(argv[0]), Path(argv[1])
    problems = check_pure(dist)
    versions = release_version(dist)
    if len(versions) != 1:
        problems.append(
            f"expected one pure wheel of {DISTRIBUTION}, found {len(versions)}"
        )
    else:
        for arch in ARCHITECTURES:
            problems += check_architecture(dist, launchers, arch, versions[0])
    for line in problems:
        print(f"check_dist_launchers: {line}")
    print(f"check_dist_launchers: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
