"""The config rollback check: it passes two trees that load the same, and fails the rest.

The release check runs it against the published earlier wheel, which a test cannot
fetch. Here the earlier release is stood in for by this tree, a copy of it with one
rule changed, or a wheel made from it, so the check's own logic is proven.
"""

import hashlib
import importlib.util
import shutil
import sys
import zipfile
from pathlib import Path

import pytest

from test_broker import REPO

spec = importlib.util.spec_from_file_location(
    "check_config_rollback", REPO / "tools" / "check_config_rollback.py"
)
assert spec is not None and spec.loader is not None
tool = importlib.util.module_from_spec(spec)
sys.modules["check_config_rollback"] = tool
spec.loader.exec_module(tool)

SRC = REPO / "src"


def make_wheel(path: Path, extra: str = "") -> str:
    with zipfile.ZipFile(path, "w") as archive:
        for file in sorted((SRC / "keysteward").rglob("*.py")):
            archive.write(file, file.relative_to(SRC).as_posix())
        if extra:
            archive.writestr(extra, "x")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_two_trees_that_load_alike_pass(capsys):
    assert tool.run(["--old-root", str(SRC), "--new-src", str(SRC)]) == 0
    assert "config rollback holds" in capsys.readouterr().out


def test_a_tree_that_accepts_what_the_other_refuses_fails(tmp_path, capsys):
    copy = tmp_path / "old"
    shutil.copytree(SRC, copy, ignore=shutil.ignore_patterns("__pycache__"))
    config = copy / "keysteward" / "config.py"
    text = config.read_text()
    assert "MAX_RUN_HOURS = 14" in text
    config.write_text(text.replace("MAX_RUN_HOURS = 14", "MAX_RUN_HOURS = 20"))
    assert tool.run(["--old-root", str(copy), "--new-src", str(SRC)]) == 1
    assert "cap-too-high" in capsys.readouterr().err


def test_a_loader_that_crashes_is_a_failure_not_a_refusal(tmp_path, capsys):
    copy = tmp_path / "old"
    shutil.copytree(SRC, copy, ignore=shutil.ignore_patterns("__pycache__"))
    config = copy / "keysteward" / "config.py"
    config.write_text(config.read_text() + '\nraise RuntimeError("broken")\n')
    assert tool.run(["--old-root", str(copy), "--new-src", str(SRC)]) == 1
    assert "a loader crashed" in capsys.readouterr().err


def test_a_wheel_that_matches_its_hash_is_unpacked_and_checked(tmp_path, capsys):
    wheel = tmp_path / "old.whl"
    digest = make_wheel(wheel)
    assert tool.run(["--old-wheel", str(wheel), "--sha256", digest]) == 0


def test_a_wheel_that_does_not_match_its_hash_is_not_read(tmp_path, capsys):
    wheel = tmp_path / "old.whl"
    make_wheel(wheel)
    assert tool.run(["--old-wheel", str(wheel), "--sha256", "0" * 64]) == 2
    assert "does not match its SHA-256" in capsys.readouterr().err


def test_a_wheel_with_a_path_that_climbs_is_refused(tmp_path, capsys):
    wheel = tmp_path / "old.whl"
    digest = make_wheel(wheel, extra="keysteward/../evil.py")
    assert tool.run(["--old-wheel", str(wheel), "--sha256", digest]) == 2
    assert "unsafe name" in capsys.readouterr().err
    assert not (tmp_path / "evil.py").exists()


@pytest.mark.parametrize(
    "argv",
    [[], ["--old-root", "x", "--old-wheel", "y"], ["--old-wheel", "missing.whl"]],
)
def test_bad_usage_is_status_two(argv):
    assert tool.run(argv) == 2


def test_every_sample_is_accepted_or_refused_as_written(tmp_path):
    # The samples carry their own expectation, and this tree's loader must agree
    # with it for each one (the comparison tests prove the other side).
    tmp_path.chmod(0o700)
    assert [s for s in tool.SAMPLES if s[2]] and [s for s in tool.SAMPLES if not s[2]]
    for name, path, expected in tool.write_samples(tmp_path):
        result = tool.load_with(SRC, path)
        assert result.get("accepted") is expected, (name, result)
