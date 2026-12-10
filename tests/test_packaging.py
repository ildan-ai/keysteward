"""The built wheel: stable names, the consumer layout, and zero runtime dependencies."""

import ast
import os
import pty
import stat
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from keysteward import errors as kerrors
from keysteward import trust as ktrust
from test_broker import REPO, SRC

if sys.platform != "win32":
    from ptyrun import run_in_terminal

STABLE = {
    "keysteward": "keysteward.cli:main",
    "key-broker-get": "keysteward.client:console_main",
    "key-broker-start": "keysteward.cli:start_main",
    "key-broker-stop": "keysteward.cli:stop_main",
    "key-broker-status": "keysteward.cli:status_main",
    "key-broker-request": "keysteward.client_request:console_main",
}


@pytest.fixture(scope="session")
def dist(tmp_path_factory) -> Dict[str, Path]:
    out = tmp_path_factory.mktemp("dist")
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--outdir",
            str(out),
            str(REPO),
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return {
        "wheel": next(out.glob("*.whl")),
        "sdist": next(out.glob("*.tar.gz")),
    }


@pytest.fixture(scope="session")
def installed(dist, tmp_path_factory) -> Path:
    """A fresh environment holding only the wheel, so `src` is nowhere on the path."""
    env_dir = tmp_path_factory.mktemp("env") / "venv"
    venv.create(env_dir, with_pip=True)
    python = env_dir / "bin" / "python"
    done = subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            str(dist["wheel"]),
        ],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return env_dir


def read_metadata(wheel: Path, name: str) -> str:
    with zipfile.ZipFile(wheel) as archive:
        member = next(n for n in archive.namelist() if n.endswith(f".dist-info/{name}"))
        return archive.read(member).decode()


def test_the_wheel_declares_the_six_console_scripts(dist):
    text = read_metadata(dist["wheel"], "entry_points.txt")
    scripts = dict(
        line.split(" = ")
        for line in text.split("[console_scripts]")[1].strip().splitlines()
        if " = " in line
    )
    assert scripts == STABLE


def project_version() -> str:
    import tomllib

    with (REPO / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def metadata_field(metadata: str, field: str) -> str:
    prefix = f"{field}: "
    return next(
        line[len(prefix) :] for line in metadata.splitlines() if line.startswith(prefix)
    )


def test_the_wheel_and_the_sdist_carry_the_new_distribution_name(dist):
    version = project_version()
    assert dist["wheel"].name == f"keysteward-{version}-py3-none-any.whl"
    assert dist["sdist"].name == f"keysteward-{version}.tar.gz"
    metadata = read_metadata(dist["wheel"], "METADATA")
    assert metadata_field(metadata, "Name") == "keysteward"
    assert metadata_field(metadata, "Version") == version
    assert "A local credential broker" in metadata_field(metadata, "Summary")


def test_the_sdist_metadata_carries_the_new_distribution_name(dist):
    version = project_version()
    with tarfile.open(dist["sdist"]) as archive:
        member = archive.extractfile(f"keysteward-{version}/PKG-INFO")
        assert member is not None
        metadata = member.read().decode()
    assert metadata_field(metadata, "Name") == "keysteward"
    assert metadata_field(metadata, "Version") == version


def test_the_wheel_holds_only_the_one_import_package_and_its_metadata(dist):
    with zipfile.ZipFile(dist["wheel"]) as archive:
        tops = {name.split("/")[0] for name in archive.namelist()}
    assert tops == {"keysteward", f"keysteward-{project_version()}.dist-info"}


def example_members(names: List[str]) -> List[str]:
    """Archive members that belong to the examples folder or to an adapter."""
    markers = ("examples/", "ks_http_adapter", "ks-http-adapter", "ks_exec", "ks-exec")
    return [name for name in names if any(mark in name for mark in markers)]


def test_the_wheel_holds_no_example(dist):
    with zipfile.ZipFile(dist["wheel"]) as archive:
        names = archive.namelist()
    assert names, "the wheel is empty"
    assert example_members(names) == []


def test_the_sdist_holds_no_example(dist):
    with tarfile.open(dist["sdist"]) as archive:
        names = archive.getnames()
    assert any(name.endswith("/pyproject.toml") for name in names)
    assert example_members(names) == []


def test_the_example_scan_sees_an_example():
    names = [
        "pkg-1/src/pkg/main.py",
        "pkg-1/examples/ks-exec/ks_exec.py",
        "pkg/ks_http_adapter.py",
    ]
    assert example_members(names) == names[1:]


def runtime_requirements(metadata: str) -> List[str]:
    """Requires-Dist lines that apply without any extra."""
    return [
        line
        for line in metadata.splitlines()
        if line.startswith("Requires-Dist:") and "extra ==" not in line
    ]


def test_the_wheel_declares_no_runtime_requirement(dist):
    assert runtime_requirements(read_metadata(dist["wheel"], "METADATA")) == []


def test_the_requirement_scan_sees_a_runtime_requirement():
    sample = (
        "Name: x\nRequires-Dist: pyyaml>=6\nRequires-Dist: pytest; extra == 'dev'\n"
    )
    assert runtime_requirements(sample) == ["Requires-Dist: pyyaml>=6"]


def third_party_imports(source: str) -> List[str]:
    stdlib = set(sys.stdlib_module_names) | {"keysteward"}
    found: List[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names = [(node.module or "").split(".")[0]]
        else:
            continue
        found += [name for name in names if name not in stdlib]
    return found


def test_the_source_imports_only_the_standard_library():
    offenders = {
        str(path.relative_to(SRC)): third_party_imports(path.read_text())
        for path in SRC.rglob("*.py")
    }
    assert {k: v for k, v in offenders.items() if v} == {}


def test_the_import_scan_catches_a_third_party_import():
    assert third_party_imports(
        "import yaml\nfrom requests import get\nimport os\n"
    ) == [
        "yaml",
        "requests",
    ]


def run_stable(
    installed: Path, name: str, *args: str, env=None, stdout=subprocess.PIPE
):
    return subprocess.run(
        [str(installed / "bin" / name), *args],
        stdout=stdout,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )


def plain_env(tmp: Path) -> Dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("KEY_BROKER") and k not in ("CLAUDECODE", "OPENCODE")
    }
    env.update(XDG_STATE_HOME=str(tmp / "state"), XDG_CONFIG_HOME=str(tmp / "config"))
    return env


def test_every_stable_name_runs_from_the_installed_wheel(installed, tmp_path):
    env = plain_env(tmp_path)
    for name in STABLE:
        assert (installed / "bin" / name).exists(), name
    status = run_stable(installed, "key-broker-status", env=env)
    assert status.returncode == 2 and b"key-broker-start" in status.stderr
    stop = run_in_terminal(
        [str(installed / "bin" / "key-broker-stop")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    assert stop.returncode == 0 and stop.stdout == b"no key broker is running\n"
    usage = run_stable(installed, "key-broker-get", env=env)
    assert (
        usage.returncode == 2 and usage.stderr == b"usage: key-broker-get <SERVICE>\n"
    )
    request = run_stable(installed, "key-broker-request", env=env)
    assert request.returncode == 2
    verb = run_stable(installed, "keysteward", env=env)
    assert verb.returncode == 2


def test_the_installed_client_refuses_to_write_to_a_terminal(installed, tmp_path):
    master, slave = pty.openpty()
    try:
        result = run_stable(
            installed,
            "key-broker-get",
            "EXAMPLE_API_KEY",
            env=plain_env(tmp_path),
            stdout=slave,
        )
    finally:
        os.close(slave)
        os.close(master)
    assert result.returncode == 2
    assert b"terminal" in result.stderr


def test_the_installed_start_refuses_inside_an_agent_session(installed, tmp_path):
    env = {**plain_env(tmp_path), "CLAUDECODE": "1"}
    result = run_in_terminal(
        [str(installed / "bin" / "key-broker-start")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    assert result.returncode == 1 and b"operator's act" in result.stderr


def test_the_installed_package_is_not_the_source_tree(installed):
    done = subprocess.run(
        [
            str(installed / "bin" / "python"),
            "-c",
            "import keysteward; print(keysteward.__file__)",
        ],
        capture_output=True,
        text=True,
        cwd="/",
    )
    assert str(SRC) not in done.stdout
    assert "site-packages" in done.stdout


def consumer_client_check(link: Path) -> Tuple[Path, str]:
    """The rule a consumer applies to the client it will run, written independently.

    The real file is regular, executable, owned by the user, and neither it nor
    any ancestor of the link or the real path is writable by group or others.
    """
    real = Path(os.path.realpath(link))
    info = real.stat()
    if not stat.S_ISREG(info.st_mode) or not os.access(real, os.X_OK):
        raise kerrors.BrokerError(f"{real} is not a regular executable")
    ktrust.check_trusted_path(str(link), os.getuid(), "client link")
    ktrust.check_trusted_path(str(real), os.getuid(), "client")
    return real, "ok"


def link_layout(installed: Path, home: Path) -> Path:
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    bin_dir.chmod(0o755)
    for name in (
        "key-broker-get",
        "key-broker-start",
        "key-broker-stop",
        "key-broker-status",
    ):
        (bin_dir / name).symlink_to(installed / "bin" / name)
    return bin_dir


def test_the_links_in_the_home_layout_pass_the_consumer_check(installed, tmp_path):
    bin_dir = link_layout(installed, tmp_path / "home")
    for name in ("key-broker-get", "key-broker-start"):
        real, verdict = consumer_client_check(bin_dir / name)
        assert verdict == "ok" and real.name == name


def test_a_group_writable_console_script_is_refused_with_its_reason(
    installed, tmp_path
):
    bin_dir = link_layout(installed, tmp_path / "home")
    script = installed / "bin" / "key-broker-get"
    original = script.stat().st_mode
    script.chmod(original | stat.S_IWGRP)
    try:
        with pytest.raises(
            kerrors.BrokerError, match="not writable by group or others"
        ) as raised:
            consumer_client_check(bin_dir / "key-broker-get")
        assert "key-broker-get" in str(raised.value)
    finally:
        script.chmod(original)


@pytest.mark.skipif(
    not os.environ.get("KEYSTEWARD_CONSUMER_CHECK"),
    reason="set KEYSTEWARD_CONSUMER_CHECK to a consumer's own client-path check",
)
def test_a_downstream_consumer_check_accepts_the_links(installed, tmp_path):
    bin_dir = link_layout(installed, tmp_path / "home")
    done = subprocess.run(
        [os.environ["KEYSTEWARD_CONSUMER_CHECK"], str(bin_dir / "key-broker-get")],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
