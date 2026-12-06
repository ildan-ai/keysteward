"""The release's checks on the launcher: the dist folder and the SBOM."""

import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from typing import Dict, Optional

import pytest

REPO = Path(__file__).resolve().parent.parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check = load("check_dist_launchers")
sbom_tool = load("add_launcher_to_sbom")

TAGS = {
    "x86_64": "manylinux2014_x86_64.musllinux_1_2_x86_64",
    "aarch64": "manylinux2014_aarch64.musllinux_1_2_aarch64",
}


def write_wheel(
    path: Path,
    binary: bytes,
    mode: int = 0o755,
    extra: bool = True,
    digest: Optional[str] = None,
) -> None:
    import hashlib

    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo("keysteward/_native/ks-launch")
        info.external_attr = (0o100000 | mode) << 16
        archive.writestr(info, binary)
        archive.writestr(
            "keysteward/_native/ks-launch.sha256",
            f"{digest or hashlib.sha256(binary).hexdigest()}  ks-launch\n",
        )
        if extra:
            archive.writestr("keysteward/_native/selfcheck.py", "print()\n")
        archive.writestr("keysteward/__init__.py", "")


def make_release(base: Path, **faults: object) -> Dict[str, Path]:
    dist, launchers = base / "dist", base / "launchers"
    dist.mkdir()
    for arch in check.ARCHITECTURES:
        binary = f"launcher for {arch}".encode()
        for replica in ("a", "b"):
            folder = launchers / f"launcher-{arch}-{replica}"
            folder.mkdir(parents=True)
            body = binary + (
                b" drift" if faults.get("drift") and replica == "b" else b""
            )
            (folder / "ks-launch").write_bytes(body)
        shipped = b"another build" if faults.get("swapped") else binary
        write_wheel(
            dist / f"ildan_keysteward-0.1.0-py3-none-{TAGS[arch]}.whl",
            shipped,
            mode=0o644 if faults.get("mode") else 0o755,
            digest="0" * 64 if faults.get("digest") else None,
        )
    with zipfile.ZipFile(dist / "ildan_keysteward-0.1.0-py3-none-any.whl", "w") as pure:
        pure.writestr("keysteward/__init__.py", "")
        if faults.get("pure_native"):
            pure.writestr("keysteward/_native/ks-launch", b"x")
    return {"dist": dist, "launchers": launchers}


def run_check(places: Dict[str, Path]) -> int:
    return check.run([str(places["dist"]), str(places["launchers"])])


def test_a_release_whose_wheels_hold_the_verified_launchers_passes(tmp_path):
    assert run_check(make_release(tmp_path)) == 0


@pytest.mark.parametrize(
    "fault",
    ["drift", "swapped", "mode", "pure_native", "digest"],
    ids=[
        "builds-differ",
        "wheel-has-another-build",
        "wrong-mode",
        "pure-wheel-has-native",
        "wrong-digest-file",
    ],
)
def test_each_fault_in_the_release_is_refused(tmp_path, fault):
    assert run_check(make_release(tmp_path, **{fault: True})) == 1


def test_a_wheel_missing_a_native_side_file_is_refused(tmp_path):
    places = make_release(tmp_path)
    arch = "x86_64"
    write_wheel(
        places["dist"] / f"ildan_keysteward-0.1.0-py3-none-{TAGS[arch]}.whl",
        b"launcher for x86_64",
        extra=False,
    )
    assert run_check(places) == 1


def test_the_sbom_names_each_launcher_with_its_sha256_from_the_wheel(tmp_path):
    import hashlib

    places = make_release(tmp_path)
    sbom: Optional[Path] = tmp_path / "bom.json"
    assert sbom is not None
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    wheels = sorted(str(w) for w in places["dist"].glob("*manylinux*.whl"))
    assert sbom_tool.run([str(sbom), *wheels]) == 0
    found = {c["bom-ref"]: c for c in json.loads(sbom.read_text())["components"]}
    assert set(found) == {"ks-launch-x86_64", "ks-launch-aarch64"}
    expected = hashlib.sha256(b"launcher for aarch64").hexdigest()
    assert found["ks-launch-aarch64"]["hashes"] == [
        {"alg": "SHA-256", "content": expected}
    ]


def test_a_wheel_without_the_two_required_tags_is_refused(tmp_path):
    places = make_release(tmp_path)
    right = places["dist"] / f"ildan_keysteward-0.1.0-py3-none-{TAGS['x86_64']}.whl"
    right.rename(places["dist"] / "ildan_keysteward-0.1.0-py3-none-linux_x86_64.whl")
    assert run_check(places) == 1


def test_an_unexpected_extra_wheel_in_dist_is_refused(tmp_path):
    places = make_release(tmp_path)
    write_wheel(places["dist"] / "ildan_keysteward-0.1.0-py3-none-win_amd64.whl", b"x")
    assert run_check(places) == 1


def test_a_linux_wheel_of_another_project_or_version_is_refused(tmp_path):
    places = make_release(tmp_path)
    right = places["dist"] / f"ildan_keysteward-0.1.0-py3-none-{TAGS['x86_64']}.whl"
    right.rename(places["dist"] / f"other_project-0.1.0-py3-none-{TAGS['x86_64']}.whl")
    assert run_check(places) == 1
    (tmp_path / "again").mkdir()
    places = make_release(tmp_path / "again")
    right = places["dist"] / f"ildan_keysteward-0.1.0-py3-none-{TAGS['aarch64']}.whl"
    right.rename(
        places["dist"] / f"ildan_keysteward-9.9.9-py3-none-{TAGS['aarch64']}.whl"
    )
    assert run_check(places) == 1


def test_an_extra_wheel_of_another_version_beside_the_good_ones_is_refused(tmp_path):
    places = make_release(tmp_path)
    write_wheel(
        places["dist"] / f"ildan_keysteward-9.9.9-py3-none-{TAGS['x86_64']}.whl",
        b"launcher for x86_64",
    )
    assert run_check(places) == 1


def test_a_version_with_glob_characters_does_not_match_another_wheel(tmp_path):
    places = make_release(tmp_path)
    pure = places["dist"] / "ildan_keysteward-0.1.0-py3-none-any.whl"
    pure.rename(places["dist"] / "ildan_keysteward-0.1[0]-py3-none-any.whl")
    for arch in ("x86_64", "aarch64"):
        (places["dist"] / f"ildan_keysteward-0.1.0-py3-none-{TAGS[arch]}.whl").rename(
            places["dist"] / f"ildan_keysteward-0.10-py3-none-{TAGS[arch]}.whl"
        )
    assert run_check(places) == 1
