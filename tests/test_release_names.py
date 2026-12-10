"""The workflows and tools name the new distribution at every place that names one.

The publisher the registry holds for the project is the repository, the workflow
file `release.yml` and the environment `pypi`. These tests read the workflows as
data and fail when a name, the publish environment or the registry address drifts.
"""

import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
PROJECT = "keysteward"


def load(name: str) -> Dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text())


def run_lines(workflow: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    for job in workflow["jobs"].values():
        for step in job.get("steps", []):
            if "run" in step:
                lines.extend(step["run"].splitlines())
    return lines


def test_the_publish_job_keeps_the_environment_and_names_the_new_project_page():
    job = load("release.yml")["jobs"]["publish"]
    assert job["environment"] == {
        "name": "pypi",
        "url": f"https://pypi.org/project/{PROJECT}/",
    }
    assert job["permissions"] == {"id-token": "write"}


def test_the_two_registry_checks_name_the_new_project():
    lines = run_lines(load("release.yml"))
    checks = [ln for ln in lines if "--project" in ln]
    assert len(checks) == 2, checks
    assert all(f"--project {PROJECT} " in ln for ln in checks), checks


def test_the_rebuild_check_names_the_new_project():
    lines = run_lines(load("rebuild-check.yml"))
    checks = [ln for ln in lines if "check_rebuild.py" in ln]
    assert len(checks) == 1
    assert f"--project {PROJECT} " in checks[0]


@pytest.mark.parametrize("name", ["ci.yml", "release.yml"])
def test_the_version_check_reads_the_new_distribution(name):
    lines = run_lines(load(name))
    reads = [ln for ln in lines if "importlib.metadata" in ln]
    assert len(reads) == 1, reads
    assert f"version('{PROJECT}')" in reads[0]


def test_the_sbom_files_carry_the_new_name():
    lines = run_lines(load("release.yml"))
    named = [ln for ln in lines if ".cdx.json" in ln and "sbom/" in ln]
    assert named, "no SBOM file name found"
    assert all(f"sbom/{PROJECT}-" in ln for ln in named), named


def audit_filter() -> str:
    """The grep line of the supply-chain job that drops the package itself."""
    lines = run_lines(load("ci.yml"))
    found = [ln.strip() for ln in lines if "runtime-reqs.txt" in ln and "grep" in ln]
    assert len(found) == 1, found
    return found[0]


def kept_after_filter(frozen: str) -> List[str]:
    """Run the workflow's own filter over a frozen list and return what it keeps."""
    line = audit_filter()
    match = re.search(r"grep (-\w+) '([^']+)'", line)
    assert match, line
    done = subprocess.run(
        ["grep", match.group(1), match.group(2)],
        input=frozen,
        capture_output=True,
        text=True,
    )
    assert done.returncode in (0, 1), done.stderr
    return done.stdout.splitlines()


def test_the_audit_filter_drops_the_package_itself_and_keeps_a_dependency():
    frozen = (
        "keysteward==2.0.0\n"
        "keysteward @ file:///work/keysteward\n"
        "-e /work/keysteward\n"
        "setuptools==80.0.0\n"
        "keysteward-extra==1.0.0\n"
    )
    assert kept_after_filter(frozen) == [
        "setuptools==80.0.0",
        "keysteward-extra==1.0.0",
    ]


def test_the_audit_filter_does_not_drop_a_dependency_it_should_audit():
    assert kept_after_filter("requests==2.0.0\n") == ["requests==2.0.0"]


def test_the_publish_gates_keep_their_order_and_have_no_condition():
    jobs = load("release.yml")["jobs"]
    assert set(jobs["publish"]["needs"]) == {
        "verify-dist",
        "precheck-registry",
        "fresh-wheels",
    }
    assert "if" not in jobs["publish"]
    assert jobs["verify-registry"]["needs"] == "publish"
    assert jobs["precheck-registry"]["needs"] == "verify-dist"


@pytest.mark.parametrize("name", ["release.yml", "ci.yml", "rebuild-check.yml"])
def test_every_action_in_a_workflow_is_pinned_to_a_full_commit(name):
    pinned = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
    for job in load(name)["jobs"].values():
        for step in job.get("steps", []):
            if "uses" in step:
                assert pinned.match(step["uses"]), step["uses"]
