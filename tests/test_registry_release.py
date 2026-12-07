"""The release's check that the registry serves the files this run built, and the workflow wiring."""

import hashlib
import importlib.util
import json
import os
import re
import shlex
import sys
import urllib.error
from pathlib import Path
from typing import Dict, List, Optional

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


registry = load("check_registry_wheels")

VERSION = "0.1.0"
NAMES = [
    f"ildan_keysteward-{VERSION}-py3-none-any.whl",
    f"ildan_keysteward-{VERSION}-py3-none-manylinux2014_x86_64.musllinux_1_2_x86_64.whl",
    f"ildan_keysteward-{VERSION}-py3-none-manylinux2014_aarch64.musllinux_1_2_aarch64.whl",
    f"ildan_keysteward-{VERSION}.tar.gz",
]


def make_dist(base: Path) -> Dict[str, str]:
    """A dist folder with one file per name; returns the SHA-256 of each."""
    dist = base / "dist"
    dist.mkdir()
    sums = {}
    for name in NAMES:
        body = f"bytes of {name}".encode()
        (dist / name).write_bytes(body)
        sums[name] = hashlib.sha256(body).hexdigest()
    return sums


def payload(files: Dict[str, str]) -> bytes:
    return json.dumps(
        {"urls": [{"filename": n, "digests": {"sha256": s}} for n, s in files.items()]}
    ).encode()


class Registry:
    """A stand-in for the registry: one reply per call, the last one repeating."""

    def __init__(self, *replies: object) -> None:
        self.replies = list(replies)
        self.calls = 0
        self.urls: List[str] = []

    def __call__(self, url: str) -> bytes:
        self.urls.append(url)
        reply = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        if isinstance(reply, Exception):
            raise reply
        assert isinstance(reply, bytes)
        return reply


def run_check(
    base: Path,
    served: Registry,
    attempts: int = 3,
    version: str = VERSION,
    before_publish: bool = False,
) -> int:
    return registry.run(
        (["--before-publish"] if before_publish else [])
        + [
            "--dist",
            str(base / "dist"),
            "--project",
            "ildan-keysteward",
            "--version",
            version,
            "--attempts",
            str(attempts),
            "--delay",
            "0",
        ],
        fetch=served,
        sleep=lambda _seconds: None,
    )


def test_a_registry_serving_the_same_bytes_passes(tmp_path):
    sums = make_dist(tmp_path)
    served = Registry(payload(sums))
    assert run_check(tmp_path, served) == 0
    assert served.urls == ["https://pypi.org/pypi/ildan-keysteward/0.1.0/json"]


def test_an_older_wheel_the_registry_kept_is_refused_and_says_to_bump(tmp_path, capsys):
    sums = make_dist(tmp_path)
    stale = dict(sums)
    stale[NAMES[1]] = hashlib.sha256(b"an older build").hexdigest()
    assert run_check(tmp_path, Registry(payload(stale))) == 1
    out = capsys.readouterr().out
    assert NAMES[1] in out
    assert "bump the version" in out


def test_a_file_the_registry_lacks_at_first_is_waited_for(tmp_path):
    sums = make_dist(tmp_path)
    lagging = {n: s for n, s in sums.items() if n != NAMES[2]}
    served = Registry(payload(lagging), payload(lagging), payload(sums))
    assert run_check(tmp_path, served) == 0
    assert served.calls == 3


def test_a_file_the_registry_never_serves_is_refused_after_the_retries(tmp_path):
    sums = make_dist(tmp_path)
    missing = {n: s for n, s in sums.items() if n != NAMES[2]}
    served = Registry(payload(missing))
    assert run_check(tmp_path, served, attempts=4) == 1
    assert served.calls == 4


def test_a_registry_that_does_not_answer_yet_is_waited_for(tmp_path):
    sums = make_dist(tmp_path)
    gone = urllib.error.HTTPError("u", 404, "not found", {}, None)  # type: ignore[arg-type]
    served = Registry(gone, urllib.error.URLError("down"), payload(sums))
    assert run_check(tmp_path, served) == 0


def test_a_registry_that_never_answers_is_refused(tmp_path):
    make_dist(tmp_path)
    served = Registry(urllib.error.URLError("down"))
    assert run_check(tmp_path, served, attempts=2) == 1


def test_a_file_on_the_registry_this_run_did_not_build_is_refused(tmp_path):
    sums = make_dist(tmp_path)
    extra = dict(sums)
    extra[f"ildan_keysteward-{VERSION}-py3-none-win_amd64.whl"] = "0" * 64
    assert run_check(tmp_path, Registry(payload(extra))) == 1


def test_a_reply_that_is_not_the_expected_json_is_refused(tmp_path):
    make_dist(tmp_path)
    assert run_check(tmp_path, Registry(b"<html>")) == 1
    assert run_check(tmp_path, Registry(b'{"urls": [{"filename": 1}]}')) == 1


def test_an_empty_dist_is_refused_rather_than_passed(tmp_path):
    (tmp_path / "dist").mkdir()
    assert run_check(tmp_path, Registry(payload({}))) == 1


@pytest.mark.parametrize("version", ["", "../x", "0.1.0/../../x", "0.1.0 "])
def test_a_version_that_is_not_a_plain_version_is_refused_before_any_request(
    tmp_path, version
):
    make_dist(tmp_path)
    served = Registry(payload({}))
    assert run_check(tmp_path, served, version=version) == 2
    assert served.calls == 0


def not_found() -> urllib.error.HTTPError:
    return urllib.error.HTTPError("u", 404, "not found", {}, None)  # type: ignore[arg-type]


def test_before_publish_a_version_the_registry_does_not_know_passes(tmp_path):
    make_dist(tmp_path)
    assert run_check(tmp_path, Registry(not_found()), before_publish=True) == 0


def test_before_publish_files_that_match_or_are_absent_pass(tmp_path):
    sums = make_dist(tmp_path)
    partial = {NAMES[0]: sums[NAMES[0]]}
    assert run_check(tmp_path, Registry(payload(partial)), before_publish=True) == 0


def test_before_publish_an_older_file_under_the_same_name_is_refused(tmp_path, capsys):
    make_dist(tmp_path)
    stale = {NAMES[1]: hashlib.sha256(b"an older build").hexdigest()}
    assert run_check(tmp_path, Registry(payload(stale)), before_publish=True) == 1
    assert NAMES[1] in capsys.readouterr().out


def test_before_publish_a_file_this_run_did_not_build_is_refused(tmp_path):
    make_dist(tmp_path)
    extra = {f"ildan_keysteward-{VERSION}-py3-none-win_amd64.whl": "0" * 64}
    assert run_check(tmp_path, Registry(payload(extra)), before_publish=True) == 1


def test_before_publish_a_registry_that_cannot_be_read_is_refused(tmp_path):
    make_dist(tmp_path)
    served = Registry(urllib.error.URLError("down"))
    assert run_check(tmp_path, served, attempts=2, before_publish=True) == 1


def test_before_publish_a_not_found_that_a_second_read_contradicts_is_refused(tmp_path):
    make_dist(tmp_path)
    stale = {NAMES[1]: hashlib.sha256(b"an older build").hexdigest()}
    served = Registry(not_found(), payload(stale))
    assert run_check(tmp_path, served, attempts=2, before_publish=True) == 1
    assert served.calls == 2


def test_before_publish_an_answer_that_never_settles_is_refused(tmp_path):
    make_dist(tmp_path)
    stale = {NAMES[1]: hashlib.sha256(b"an older build").hexdigest()}
    served = Registry(not_found(), payload(stale), not_found())
    assert run_check(tmp_path, served, attempts=3, before_publish=True) == 1


def test_before_publish_a_clean_answer_is_read_twice(tmp_path):
    make_dist(tmp_path)
    served = Registry(not_found())
    assert run_check(tmp_path, served, before_publish=True) == 0
    assert served.calls == 2


def test_after_publish_a_version_the_registry_does_not_know_is_refused(tmp_path):
    make_dist(tmp_path)
    assert run_check(tmp_path, Registry(not_found()), attempts=2) == 1


# The workflow wiring. These read release.yml as data, so a later edit that drops a
# control fails here.

WORKFLOW = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())


def steps_of(job: str) -> List[dict]:
    return WORKFLOW["jobs"][job]["steps"]


def run_text(job: str) -> str:
    return "\n".join(s.get("run", "") for s in steps_of(job))


def test_the_pip_upgrade_in_the_sbom_step_names_an_exact_version():
    text = run_text("assemble")
    lines = [ln for ln in text.splitlines() if "pip install" in ln and "pip" in ln]
    upgrades = [ln for ln in lines if "--upgrade pip" in ln or "-U pip" in ln]
    assert not upgrades, upgrades
    assert re.search(r"pip install .*'pip==\d+(\.\d+)+'", text), text


def test_the_publish_step_asks_for_attestations_and_keeps_skip_existing():
    publish = [s for s in steps_of("publish") if "pypi-publish" in s.get("uses", "")]
    assert len(publish) == 1
    assert publish[0]["with"]["attestations"] is True
    assert publish[0]["with"]["skip-existing"] is True


def test_the_publish_action_is_pinned_to_a_commit():
    publish = [s for s in steps_of("publish") if "pypi-publish" in s.get("uses", "")]
    assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", publish[0]["uses"])


def test_a_job_after_publish_compares_the_registry_with_the_dist_of_this_run():
    job = WORKFLOW["jobs"]["verify-registry"]
    assert "publish" in job["needs"]
    uses = [
        s.get("with", {})
        for s in job["steps"]
        if "download-artifact" in s.get("uses", "")
    ]
    assert {"name": "dist", "path": "dist"} in [
        {k: w[k] for k in ("name", "path") if k in w} for w in uses
    ]
    assert "tools/check_registry_wheels.py" in run_text("verify-registry")


def test_publish_waits_for_a_check_that_the_registry_holds_no_other_bytes():
    job = WORKFLOW["jobs"]["precheck-registry"]
    assert "--before-publish" in run_text("precheck-registry")
    assert "precheck-registry" in WORKFLOW["jobs"]["publish"]["needs"]
    assert "verify-dist" in WORKFLOW["jobs"]["publish"]["needs"]
    assert "id-token" not in job.get("permissions", {})
    assert "environment" not in job


def test_publish_waits_for_a_fresh_install_of_every_assembled_wheel():
    job = WORKFLOW["jobs"]["fresh-wheels"]
    assert "fresh-wheels" in WORKFLOW["jobs"]["publish"]["needs"]
    assert "id-token" not in job.get("permissions", {})
    assert "environment" not in job
    cells = {(c["os"], c["glob"]) for c in job["strategy"]["matrix"]["include"]}
    assert {os_name for os_name, _ in cells} == {
        "ubuntu-latest",
        "macos-latest",
        "windows-latest",
        "ubuntu-24.04-arm",
    }
    # One cell per wheel the release assembles: the pure wheel on three systems and
    # a platform wheel for each Linux architecture, on a runner of that architecture.
    assert ("ubuntu-24.04-arm", "*manylinux*aarch64.whl") in cells
    assert ("ubuntu-latest", "*manylinux*x86_64.whl") in cells
    assert sum(1 for _, g in cells if g == "*-py3-none-any.whl") == 3
    assert "tools/check_fresh_wheel.py" in run_text("fresh-wheels")


def test_each_launcher_is_built_on_a_runner_of_its_own_architecture():
    # The aarch64 launcher once ran under an emulator installed from the runner's apt
    # repository; a runner image without that package then failed the release before
    # anything was built. A hosted runner of each architecture needs no emulator.
    job = WORKFLOW["jobs"]["launcher-build"]
    assert job["runs-on"] == (
        "${{ matrix.arch == 'aarch64' && 'ubuntu-24.04-arm' || 'ubuntu-latest' }}"
    )
    assert "qemu" not in run_text("launcher-build")
    assert "apt-get" not in run_text("launcher-build")


def test_the_github_release_waits_for_the_registry_check():
    needs: Optional[object] = WORKFLOW["jobs"]["github-release"]["needs"]
    assert isinstance(needs, list) and "verify-registry" in needs


def test_the_registry_check_does_not_gain_the_publish_permission():
    job = WORKFLOW["jobs"]["verify-registry"]
    assert "id-token" not in job.get("permissions", {})
    assert "environment" not in job


WORKFLOW_DIR = REPO / ".github" / "workflows"
LOCAL_TARGET = re.compile(r"^(\.|/|dist/|\$)")


def unpinned_installs(text: str) -> List[str]:
    """Every pip install requirement in a run script that has no exact version."""
    found = []
    for line in text.replace("\\\n", " ").splitlines():
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            words = line.split()
        for i in range(len(words) - 1):
            if words[i] != "pip" and not words[i].endswith("/pip"):
                continue
            if words[i + 1] != "install":
                continue
            skip_next = False
            for word in words[i + 2 :]:
                if skip_next:
                    skip_next = False
                    continue
                if word in ("-c", "--constraint"):
                    skip_next = True
                    continue
                if word.startswith("-") or LOCAL_TARGET.search(word):
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.!+\-]+", word):
                    found.append(word)
    return found


@pytest.mark.parametrize(
    "path", sorted(WORKFLOW_DIR.glob("*.yml")), ids=lambda p: p.name
)
def test_every_pip_install_in_a_workflow_names_an_exact_version(path):
    jobs = yaml.safe_load(path.read_text())["jobs"]
    bad = []
    for name, job in jobs.items():
        for step in job.get("steps", []):
            bad += [f"{name}: {w}" for w in unpinned_installs(step.get("run", ""))]
    assert not bad, bad


def test_the_pin_check_refuses_an_unpinned_upgrade_and_a_bare_tool():
    assert unpinned_installs("python -m pip install --upgrade pip") == ["pip"]
    assert unpinned_installs("pip install --quiet pip-audit") == ["pip-audit"]
    assert unpinned_installs("/x/bin/pip install pytest 'pyyaml==6.0.4'") == ["pytest"]
    assert unpinned_installs("pip install -e '.[dev]'") == []
    assert unpinned_installs("pip install -c constraints-dev.txt -e '.[dev]'") == []
    assert unpinned_installs("pip install -c constraints-dev.txt pytest") == ["pytest"]
    assert unpinned_installs("pip install --no-index --no-deps dist/*.whl") == []
    assert unpinned_installs("pip install 'build==1.2.2' 'wheel==0.45.1'") == []
    assert unpinned_installs("pip install 'tool==1.*'") == ["tool==1.*"]
    assert unpinned_installs("pip install /tmp/wheels/*manylinux*.whl") == []


DEV_CONSTRAINTS = "constraints-dev.txt"
DEV_INSTALL = re.compile(r"""\.\[[^\]]*\bdev\b[^\]]*\]""")


def dev_installs_without_constraints(text: str) -> List[str]:
    """Every pip install of the dev extras that does not pass the constraints file."""
    found = []
    for line in text.replace("\\\n", " ").splitlines():
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            words = line.split()
        for i in range(len(words) - 1):
            if words[i] != "pip" and not words[i].endswith("/pip"):
                continue
            if words[i + 1] != "install":
                continue
            rest = words[i + 2 :]
            if not any(DEV_INSTALL.search(w) for w in rest):
                continue
            has_c = any(
                w in ("-c", "--constraint") and rest[j + 1] == DEV_CONSTRAINTS
                for j, w in enumerate(rest[:-1])
            ) or any(
                w in (f"-c{DEV_CONSTRAINTS}", f"--constraint={DEV_CONSTRAINTS}")
                for w in rest
            )
            if not has_c:
                found.append(line.strip())
    return found


@pytest.mark.parametrize(
    "path", sorted(WORKFLOW_DIR.glob("*.yml")), ids=lambda p: p.name
)
def test_every_dev_install_in_a_workflow_passes_the_constraints_file(path):
    jobs = yaml.safe_load(path.read_text())["jobs"]
    bad = []
    for name, job in jobs.items():
        for step in job.get("steps", []):
            bad += [
                f"{name}: {w}"
                for w in dev_installs_without_constraints(step.get("run", ""))
            ]
    assert not bad, bad


def test_the_dev_install_check_refuses_a_missing_or_wrong_constraints_file():
    assert dev_installs_without_constraints("pip install -e '.[dev]'") != []
    assert dev_installs_without_constraints("pip install -c other.txt -e .[dev]") != []
    assert (
        dev_installs_without_constraints(
            "pip install -c constraints-dev.txt -e '.[dev]'"
        )
        == []
    )
    assert (
        dev_installs_without_constraints(
            "pip install --constraint=constraints-dev.txt -e '.[dev]'"
        )
        == []
    )
    assert dev_installs_without_constraints("pip install -e .") == []


def test_the_constraints_file_pins_every_line_exactly_and_covers_every_dev_extra():
    path = REPO / DEV_CONSTRAINTS
    assert path.is_file(), f"{DEV_CONSTRAINTS} is missing"
    lines = [
        ln.split("#")[0].strip()
        for ln in path.read_text().splitlines()
        if ln.split("#")[0].strip()
    ]
    bad = [
        ln
        for ln in lines
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.!+\-]+", ln)
    ]
    assert not bad, bad
    pinned = {ln.split("==")[0].lower().replace("_", "-") for ln in lines}
    extras = yaml_free_dev_extras()
    assert extras <= pinned, sorted(extras - pinned)


def yaml_free_dev_extras() -> set:
    text = (REPO / "pyproject.toml").read_text()
    match = re.search(r"^dev = \[(.*?)\]", text, re.M | re.S)
    assert match, "pyproject.toml has no dev extra"
    names = re.findall(r'"([A-Za-z0-9_.\-]+)', match.group(1))
    return {n.lower().replace("_", "-") for n in names}


def pinned_versions() -> Dict[str, str]:
    pins = {}
    for ln in (REPO / DEV_CONSTRAINTS).read_text().splitlines():
        ln = ln.split("#")[0].strip()
        if ln:
            name, version = ln.split("==")
            pins[name.lower().replace("_", "-")] = version
    return pins


@pytest.mark.skipif(
    not os.environ.get("CI"),
    reason="a developer environment is not built from the pins",
)
def test_every_distribution_the_dev_extras_install_is_pinned_at_the_installed_version():
    from importlib import metadata

    def norm(name: str) -> str:
        head = re.split(r"[\s;\[<>=!~(]", name.strip(), maxsplit=1)[0]
        return head.lower().replace("_", "-")

    pins = pinned_versions()
    installed = {norm(d.metadata["Name"]): d for d in metadata.distributions()}
    # Walk what the package requires, through what is installed. Tools the runner
    # image ships for its own use are not part of this closure.
    todo = ["ildan-keysteward"]
    closure: Dict[str, str] = {}
    while todo:
        dist = installed[todo.pop()]
        for req in dist.requires or []:
            name = norm(req)
            if name in installed and name not in closure and name != "pip":
                closure[name] = installed[name].version
                todo.append(name)
    unpinned = sorted(n for n in closure if n not in pins)
    assert not unpinned, f"installed but not in {DEV_CONSTRAINTS}: {unpinned}"
    drift = {n: (v, pins[n]) for n, v in closure.items() if v != pins[n]}
    assert not drift, f"installed version differs from the pin: {drift}"
