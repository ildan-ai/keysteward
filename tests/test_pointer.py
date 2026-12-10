"""The pointer release of the old project: no code, no dependency, and no way to publish
the new project.

The old project `ildan-keysteward` gets one last release, built from `pointer/` by its
own workflow `release-pointer.yml`. It ships no module because both projects ship the
import package `keysteward`: a pointer that held a module or depended on `keysteward`
would make pip install the new files and then remove them again as the old project's.
These tests read the project file, the built files and the workflows as data.
"""

import fnmatch
import hashlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import venv
import zipfile
from pathlib import Path
from typing import Dict, List

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
POINTER = REPO / "pointer"
WORKFLOWS = REPO / ".github" / "workflows"
OLD = "ildan-keysteward"
NEW = "keysteward"
POINTER_TAG_FILTER = "v-pointer-[0-9]*"


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "pointer_check_dist", POINTER / "check_dist.py"
    )
    assert spec and spec.loader, "pointer/check_dist.py is missing"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def project_table() -> dict:
    with (POINTER / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text())


def tag_filters(name: str) -> List[str]:
    triggers = workflow(name).get("on", workflow(name).get(True))
    return list(triggers["push"]["tags"])


def matches(filters: List[str], tag: str) -> bool:
    return any(fnmatch.fnmatchcase(tag, pattern) for pattern in filters)


@pytest.fixture(scope="module")
def built(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("pointer-dist") / "dist"
    done = subprocess.run(
        [
            sys.executable,
            str(POINTER / "build.py"),
            "--outdir",
            str(out),
            "--no-isolation",
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stdout[-1500:] + done.stderr[-1500:]
    return out


def wheel_of(dist: Path) -> Path:
    (wheel,) = dist.glob("*.whl")
    return wheel


def sdist_of(dist: Path) -> Path:
    (sdist,) = dist.glob("*.tar.gz")
    return sdist


# ---------------------------------------------------------------- the project file


def test_the_project_is_the_old_name_at_a_version_above_the_last_release():
    from packaging.version import Version

    table = project_table()["project"]
    assert table["name"] == OLD
    assert Version(table["version"]) > Version("0.2.0"), (
        "the pointer must sort above the last real release of the old project"
    )


def test_the_project_file_declares_no_dependency_no_script_and_no_module():
    table = project_table()
    project = table["project"]
    assert project["dependencies"] == [], (
        "a dependency on keysteward breaks the upgrade"
    )
    for key in ("optional-dependencies", "scripts", "gui-scripts", "entry-points"):
        assert key not in project, f"the pointer declares {key}"
    setuptools = table["tool"]["setuptools"]
    assert setuptools["packages"] == [], "the pointer must ship no import package"
    assert "py-modules" not in setuptools and "package-data" not in setuptools


def test_the_description_and_the_readme_say_where_to_go_and_what_to_avoid():
    project = project_table()["project"]
    assert NEW in project["description"] and "moved" in project["description"].lower()
    readme = (POINTER / "README.md").read_text()
    assert "pip install keysteward" in readme
    assert "new environment" in readme
    assert "removes" in readme and "0.2.0" in readme, (
        "the page must warn that installing over an old environment removes its files"
    )
    assert "https://github.com/ildan-ai/keysteward" in readme


BANNED = [
    "leverag", "delve", "robust", "tapestry", "multifaceted", "paradigm", "synergy",
    "holistic", "navigate the complexities", "rapidly evolving landscape",
    "it's important to note",
]  # fmt: skip
INTERNAL = [
    r"/Users/",
    r"\bADR\b",
    r"\bD262",
    r"Am13",
    r"\.claude",
    r"for" r"ge",
]  # split so the private-term scrub does not flag this list


@pytest.mark.parametrize(
    "name", ["README.md", "pyproject.toml", "check_dist.py", "build.py"]
)
def test_the_pointer_files_keep_the_plain_voice_and_name_nothing_internal(name):
    text = (POINTER / name).read_text()
    assert "—" not in text and "–" not in text, "a long dash"
    lowered = text.lower()
    assert not [word for word in BANNED if word in lowered]
    assert not [p for p in INTERNAL if re.search(p, text)], "an internal name"


def test_the_license_is_the_repository_license():
    assert (POINTER / "LICENSE").read_bytes() == (REPO / "LICENSE").read_bytes()


# ---------------------------------------------------------------- the built files


def test_the_build_makes_one_empty_wheel_and_one_sdist(built):
    names = sorted(p.name for p in built.iterdir())
    assert names == [
        "ildan_keysteward-0.2.1-py3-none-any.whl",
        "ildan_keysteward-0.2.1.tar.gz",
    ]
    with zipfile.ZipFile(wheel_of(built)) as archive:
        members = archive.namelist()
    outside = [
        n for n in members if not n.startswith("ildan_keysteward-0.2.1.dist-info/")
    ]
    assert outside == [], (
        f"the wheel holds files outside its metadata folder: {outside}"
    )
    assert not [n for n in members if n.endswith((".py", ".pth", "entry_points.txt"))]


def test_the_wheel_metadata_has_no_requirement(built):
    with zipfile.ZipFile(wheel_of(built)) as archive:
        meta = archive.read("ildan_keysteward-0.2.1.dist-info/METADATA").decode()
    assert f"Name: {OLD}\n" in meta
    assert "Requires-Dist" not in meta and "Provides-Extra" not in meta
    assert "pip install keysteward" in meta, "the page text did not reach the metadata"


def test_the_sdist_holds_no_source_for_a_module(built):
    with tarfile.open(sdist_of(built)) as archive:
        names = archive.getnames()
    assert not [n for n in names if n.endswith(".py")], names
    assert not [n for n in names if "/src/" in n or n.endswith("/keysteward")], names


def digests(dist: Path) -> Dict[str, str]:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(dist.iterdir())
    }


def test_the_build_is_byte_for_byte_reproducible(built, tmp_path):
    again = tmp_path / "tree"
    shutil.copytree(
        REPO,
        again,
        ignore=shutil.ignore_patterns(
            ".git", "dist", "build", "*.egg-info", "__pycache__", ".venv", "_native"
        ),
    )
    for path in again.rglob("*"):
        if path.is_file():
            path.chmod(0o700 if os.access(path, os.X_OK) else 0o600)
            os.utime(path, (1_500_000_000, 1_500_000_000))
    out = tmp_path / "second"
    done = subprocess.run(
        [
            sys.executable,
            str(again / "pointer" / "build.py"),
            "--outdir",
            str(out),
            "--no-isolation",
        ],
        capture_output=True,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"},
    )
    assert done.returncode == 0, done.stderr[-1500:]
    assert digests(out) == digests(built)


def test_the_checker_passes_what_the_build_made(built):
    done = subprocess.run(
        [sys.executable, str(POINTER / "check_dist.py"), "dist", "--dist", str(built),
         "--tag", "v-pointer-0.2.1"],
        capture_output=True,
        text=True,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr


# ------------------------------------------------- the checker refuses the wrong bytes


def rewrite_wheel(src: Path, dst: Path, edit) -> None:
    with zipfile.ZipFile(src) as source:
        files = {n: source.read(n) for n in source.namelist()}
    edit(files)
    with zipfile.ZipFile(dst, "w") as out:
        for name, data in files.items():
            out.writestr(name, data)


def copy_dist(built: Path, tmp_path: Path) -> Path:
    target = tmp_path / "mutant"
    shutil.copytree(built, target)
    return target


def run_checker(
    dist: Path, tag: str = "v-pointer-0.2.1"
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(POINTER / "check_dist.py"),
            "dist",
            "--dist",
            str(dist),
            "--tag",
            tag,
        ],
        capture_output=True,
        text=True,
    )


def mutate_wheel(built: Path, tmp_path: Path, edit) -> Path:
    target = copy_dist(built, tmp_path)
    wheel = wheel_of(target)
    rewrite_wheel(wheel, wheel, edit)
    return target


def test_the_checker_refuses_a_wheel_that_ships_a_module(built, tmp_path):
    target = mutate_wheel(
        built, tmp_path, lambda f: f.update({"keysteward/__init__.py": b""})
    )
    done = run_checker(target)
    assert done.returncode == 1
    assert "outside its metadata folder" in done.stdout + done.stderr


def test_the_checker_refuses_a_requirement_on_the_new_project(built, tmp_path):
    def edit(files):
        key = "ildan_keysteward-0.2.1.dist-info/METADATA"
        files[key] = files[key].replace(
            b"Name: ildan-keysteward\n",
            b"Name: ildan-keysteward\nRequires-Dist: keysteward\n",
        )

    done = run_checker(mutate_wheel(built, tmp_path, edit))
    assert done.returncode == 1
    assert "Requires-Dist" in done.stdout + done.stderr


@pytest.mark.parametrize(
    "field", ["requires-dist", "REQUIRES-DIST", "Requires-dist", "provides-extra"]
)
def test_the_checker_reads_metadata_field_names_without_case(built, tmp_path, field):
    """Metadata is a mail header: a lower-case field is the same field."""
    wheel_target = mutate_wheel(
        built,
        tmp_path / "w",
        lambda f: f.update(
            {
                "ildan_keysteward-0.2.1.dist-info/METADATA": f[
                    "ildan_keysteward-0.2.1.dist-info/METADATA"
                ].replace(
                    b"Name: ildan-keysteward\n",
                    f"Name: ildan-keysteward\n{field}: x\n".encode(),
                )
            }
        ),
    )
    done = run_checker(wheel_target)
    assert done.returncode == 1, f"a {field} line in the wheel passed"
    assert field in done.stdout + done.stderr

    sdist_target = copy_dist(built, tmp_path / "s")
    sdist = sdist_of(sdist_target)
    with tarfile.open(sdist) as source:
        info = source.extractfile("ildan_keysteward-0.2.1/PKG-INFO").read()
    add_to_sdist(
        sdist_target,
        "ildan_keysteward-0.2.1/PKG-INFO",
        info.replace(
            b"Name: ildan-keysteward\n",
            f"Name: ildan-keysteward\n{field}: x\n".encode(),
        ),
    )
    done = run_checker(sdist_target)
    assert done.returncode == 1, f"a {field} line in the sdist passed"
    assert field in done.stdout + done.stderr


def test_the_checker_refuses_a_console_script(built, tmp_path):
    name = "ildan_keysteward-0.2.1.dist-info/entry_points.txt"
    done = run_checker(
        mutate_wheel(
            built,
            tmp_path,
            lambda f: f.update(
                {name: b"[console_scripts]\nkeysteward = keysteward.cli:main\n"}
            ),
        )
    )
    assert done.returncode == 1
    assert "entry_points.txt" in done.stdout + done.stderr


def add_to_sdist(dist: Path, member: str, data: bytes) -> None:
    """Add a member to the sdist, or replace its content when the name is there."""
    sdist = sdist_of(dist)
    with tarfile.open(sdist) as source:
        kept = [
            (m, source.extractfile(m).read() if m.isfile() else None)
            for m in source.getmembers()
        ]
    with tarfile.open(sdist, "w:gz") as out:
        for info, body in kept:
            if info.name == member:
                continue
            out.addfile(info, io.BytesIO(body) if body is not None else None)
        extra = tarfile.TarInfo(member)
        extra.size = len(data)
        out.addfile(extra, io.BytesIO(data))


@pytest.mark.parametrize(
    "member, data",
    [
        (
            "pyproject.toml",
            b'[build-system]\nrequires = ["setuptools", "keysteward"]\n',
        ),
        ("README.md", b"changed\n"),
        ("LICENSE", b"changed\n"),
        ("setup.cfg", b"[options]\ninstall_requires = keysteward\n"),
    ],
)
def test_the_checker_refuses_an_sdist_file_that_is_not_the_one_in_the_tree(
    built, tmp_path, member, data
):
    target = copy_dist(built, tmp_path)
    add_to_sdist(target, f"ildan_keysteward-0.2.1/{member}", data)
    done = run_checker(target)
    assert done.returncode == 1, f"an sdist with another {member} passed"
    assert member in done.stdout + done.stderr


@pytest.mark.parametrize(
    "member", ["PKG-INFO", "ildan_keysteward.egg-info/PKG-INFO"], ids=["outer", "inner"]
)
def test_the_checker_reads_every_metadata_file_of_the_sdist_for_a_requirement(
    built, tmp_path, member
):
    target = copy_dist(built, tmp_path)
    add_to_sdist(
        target,
        f"ildan_keysteward-0.2.1/{member}",
        b"Metadata-Version: 2.1\nName: ildan-keysteward\nRequires-Dist: keysteward\n",
    )
    done = run_checker(target)
    assert done.returncode == 1, f"an sdist with a requirement in {member} passed"
    assert "Requires-Dist" in done.stdout + done.stderr


@pytest.mark.parametrize(
    "member",
    ["evil.pyw", "setup.py", "data.bin", "ildan_keysteward.egg-info/entry_points.txt"],
)
def test_the_checker_refuses_any_sdist_member_the_build_does_not_make(
    built, tmp_path, member
):
    target = copy_dist(built, tmp_path)
    add_to_sdist(target, f"ildan_keysteward-0.2.1/{member}", b"x = 1\n")
    done = run_checker(target)
    assert done.returncode == 1, "an sdist with an unlisted member passed"
    assert member in done.stdout + done.stderr


def test_the_checker_refuses_a_wheel_named_for_the_new_project(built, tmp_path):
    target = copy_dist(built, tmp_path)
    wheel = wheel_of(target)
    wheel.rename(target / "keysteward-0.2.1-py3-none-any.whl")
    done = run_checker(target)
    assert done.returncode == 1
    assert "keysteward-0.2.1-py3-none-any.whl" in done.stdout + done.stderr


def test_the_checker_refuses_a_file_the_build_did_not_make(built, tmp_path):
    target = copy_dist(built, tmp_path)
    (target / "keysteward-2.0.0-py3-none-any.whl").write_bytes(b"x")
    done = run_checker(target)
    assert done.returncode == 1
    assert "keysteward-2.0.0-py3-none-any.whl" in done.stdout + done.stderr


@pytest.mark.parametrize(
    "tag",
    ["v-pointer-0.2.2", "v0.2.1", "v2.0.0", "v-pointer-0.2.1x", "pointer-0.2.1", ""],
)
def test_the_checker_refuses_a_tag_that_is_not_this_pointer_version(built, tag):
    assert run_checker(built, tag).returncode == 1


def test_the_checker_names_the_project_without_the_workflow_holding_the_name():
    done = subprocess.run(
        [sys.executable, str(POINTER / "check_dist.py"), "print", "project"],
        capture_output=True,
        text=True,
    )
    assert done.stdout.strip() == OLD


# ---------------------------------------------------------------- the upgrade path


def test_upgrading_an_old_install_to_the_pointer_leaves_no_half_package(
    built, tmp_path
):
    """Both projects own the import package `keysteward`: the pointer removes it whole."""
    old_src = tmp_path / "old"
    (old_src / "keysteward").mkdir(parents=True)
    (old_src / "keysteward" / "__init__.py").write_text("X = 1\n")
    (old_src / "pyproject.toml").write_text(
        '[build-system]\nrequires=["setuptools"]\nbuild-backend="setuptools.build_meta"\n'
        '[project]\nname="ildan-keysteward"\nversion="0.2.0"\n'
        '[tool.setuptools]\npackages=["keysteward"]\n'
    )
    old_dist = tmp_path / "old-dist"
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--wheel",
            "--outdir",
            str(old_dist),
            str(old_src),
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-1500:]
    env_dir = tmp_path / "venv"
    venv.create(env_dir, with_pip=False)
    python = env_dir / "bin" / "python"

    def pip(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "pip", "--python", str(python), *args],
            capture_output=True,
            text=True,
        )

    assert (
        pip(
            "install", "--no-index", "--no-deps", str(next(old_dist.glob("*.whl")))
        ).returncode
        == 0
    )
    probe = [str(python), "-I", "-c", "import keysteward"]
    assert subprocess.run(probe).returncode == 0
    upgraded = pip("install", "--no-index", "--no-deps", str(wheel_of(built)))
    assert upgraded.returncode == 0, upgraded.stderr[-1500:]
    gone = subprocess.run(probe, capture_output=True, text=True)
    assert gone.returncode != 0 and "ModuleNotFoundError" in gone.stderr
    leftovers = list((env_dir / "lib").rglob("keysteward"))
    assert leftovers == [], f"the old files were not removed whole: {leftovers}"
    listing = pip("list", "--format=freeze").stdout
    assert f"{OLD}==0.2.1" in listing and "0.2.0" not in listing
    checked = subprocess.run(
        [
            sys.executable,
            str(POINTER / "check_dist.py"),
            "installed",
            "--venv",
            str(env_dir),
        ],
        capture_output=True,
        text=True,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr


# ------------------------------------------------------ the workflow, read as data


def test_the_pointer_workflow_runs_only_on_its_own_tag():
    flow = workflow("release-pointer.yml")
    triggers = flow.get("on", flow.get(True))
    assert list(triggers) == ["push"], (
        "the pointer workflow has a trigger besides a tag push"
    )
    assert tag_filters("release-pointer.yml") == [POINTER_TAG_FILTER]
    assert flow["name"] == "Release pointer to PyPI"


@pytest.mark.parametrize("tag", ["v-pointer-0.2.1", "v-pointer-0.2.2"])
def test_a_pointer_tag_starts_the_pointer_workflow_and_never_the_new_release(tag):
    assert matches(tag_filters("release-pointer.yml"), tag)
    assert not matches(tag_filters("release.yml"), tag), (
        "the new project's workflow would start"
    )
    assert fnmatch.fnmatchcase(tag, "v*"), (
        "the tag rules and the pypi environment cover v* tags"
    )


@pytest.mark.parametrize("tag", ["v2.0.0", "v2.0.1", "v0.2.1", "v10.0.0", "v2.0.0-rc1"])
def test_a_release_tag_starts_the_new_release_and_never_the_pointer(tag):
    assert matches(tag_filters("release.yml"), tag)
    assert not matches(tag_filters("release-pointer.yml"), tag), (
        "the pointer would publish"
    )


def test_the_rebuild_check_does_not_follow_the_pointer_workflow():
    flow = workflow("rebuild-check.yml")
    triggers = flow.get("on", flow.get(True))
    assert triggers["workflow_run"]["workflows"] == [workflow("release.yml")["name"]]
    assert workflow("release-pointer.yml")["name"] != workflow("release.yml")["name"]


def test_only_the_publish_job_can_mint_a_registry_token_and_it_needs_the_checks():
    jobs = workflow("release-pointer.yml")["jobs"]
    minting = [n for n, j in jobs.items() if "id-token" in j.get("permissions", {})]
    assert minting == ["publish"]
    publish = jobs["publish"]
    assert publish["environment"]["name"] == "pypi"
    assert publish["permissions"] == {"id-token": "write"}
    assert set(publish["needs"]) == {"build", "fresh-install", "precheck-registry"}
    for name in ("precheck-registry", "verify-registry", "build", "fresh-install"):
        assert "environment" not in jobs[name]


def test_the_workflow_publishes_only_the_pointer_folder_and_names_no_project_itself():
    text = (WORKFLOWS / "release-pointer.yml").read_text()
    assert OLD not in text and f"project/{NEW}" not in text
    jobs = workflow("release-pointer.yml")["jobs"]
    steps = jobs["publish"]["steps"]
    uploads = [s for s in steps if "pypi-publish" in s.get("uses", "")]
    assert len(uploads) == 1
    assert uploads[0]["with"]["packages-dir"] == "dist-pointer/"
    downloads = [s["with"] for s in steps if "download-artifact" in s.get("uses", "")]
    assert downloads == [{"name": "dist-pointer", "path": "dist-pointer/"}]
    registry = [
        line
        for job in ("precheck-registry", "verify-registry")
        for step in jobs[job]["steps"]
        for line in step.get("run", "").replace("\\\n", " ").splitlines()
        if "check_registry_wheels.py" in line
    ]
    assert len(registry) == 2, registry
    for line in registry:
        assert '--project "$(python pointer/check_dist.py print project)"' in line, line


def test_the_build_job_checks_the_files_and_the_tag_before_anything_is_uploaded():
    steps = workflow("release-pointer.yml")["jobs"]["build"]["steps"]
    runs = "\n".join(s.get("run", "") for s in steps)
    assert 'check_dist.py dist --dist dist-pointer --tag "$GITHUB_REF_NAME"' in runs
    assert "tools/scrub.py --wheel" in runs and "--sdist" in runs
    assert runs.index("check_dist.py dist") < runs.index("tools/scrub.py")


def test_no_other_workflow_publishes_the_pointer_folder():
    for path in WORKFLOWS.glob("*.yml"):
        if path.name == "release-pointer.yml":
            continue
        assert "pointer/" not in path.read_text(), path.name


# ------------------------------------------- the new project's files stay clean of it


def test_the_pointer_folder_is_a_control_path():
    owners = (REPO / ".github" / "CODEOWNERS").read_text()
    assert re.search(r"^/pointer/\s+@\S+$", owners, re.M), (
        "pointer/ has no code owner line"
    )
    assert re.search(r"^/\.github/\s+@\S+$", owners, re.M)


def test_the_sdist_of_the_new_project_leaves_the_pointer_out(tmp_path):
    out = tmp_path / "root"
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--sdist",
            "--outdir",
            str(out),
            str(REPO),
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-1500:]
    with tarfile.open(next(out.glob("*.tar.gz"))) as archive:
        names = archive.getnames()
    assert not [n for n in names if "/pointer/" in n], (
        "the new project's sdist carries the pointer"
    )
    assert any(n.endswith("/pyproject.toml") for n in names), (
        "the control: a known file is listed"
    )
