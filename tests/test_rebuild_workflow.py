"""A rebuild workflow: anyone's tag can be rebuilt and compared, reading nothing from the release run.

These read rebuild-check.yml as data. The workflow rebuilds the pure wheel, the
sdist and both launchers from the tag, then compares them with the released files.
It runs on a release event or by hand, holds only read permission, and never
touches an artifact or an identity of the release run that produced the files.
"""

import re
from pathlib import Path
from typing import Dict, List

import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO / ".github" / "workflows" / "rebuild-check.yml"
WF = yaml.safe_load(WORKFLOW_PATH.read_text())
JOBS: Dict[str, dict] = WF["jobs"]
TRIGGERS = WF.get("on", WF.get(True))
RELEASE = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())
RUNS_ON = RELEASE["jobs"]["launcher-build"]["runs-on"]
BUILD_IMAGE = RELEASE["jobs"]["launcher-build"]["env"]["BUILD_IMAGE"]
FILE_TEXT = WORKFLOW_PATH.read_text()


def steps_of(job: str) -> List[dict]:
    return JOBS[job]["steps"]


def run_text(job: str) -> str:
    return "\n".join(s.get("run", "") for s in steps_of(job))


def test_the_triggers_are_a_published_release_and_a_manual_tag():
    assert TRIGGERS["release"]["types"] == ["published"]
    dispatch = TRIGGERS["workflow_dispatch"]
    assert dispatch["inputs"]["tag"]["required"] is True


def test_the_workflow_stays_a_reader_with_no_secret_and_no_publisher():
    assert WF["permissions"] == {"contents": "read"}
    for name, job in JOBS.items():
        assert "environment" not in job, name
        grants = job.get("permissions", {})
        assert grants in ({}, {"contents": "read"}), name
    assert "id-token" not in FILE_TEXT
    assert "secrets." not in FILE_TEXT
    assert "pypa/gh-action-pypi-publish" not in FILE_TEXT


def test_every_action_is_pinned_and_no_script_expands_an_expression():
    bad_pins = [
        f"{name}: {step['uses']}"
        for name, job in JOBS.items()
        for step in job.get("steps", [])
        if "uses" in step and not re.search(r"@[0-9a-f]{40}$", step["uses"])
    ]
    assert not bad_pins, bad_pins
    expanded = [
        f"{name}: step {i}"
        for name, job in JOBS.items()
        for i, step in enumerate(job.get("steps", []))
        if "${{" in step.get("run", "")
    ]
    assert not expanded, expanded


def test_a_first_job_validates_the_tag_shape_and_hands_it_on():
    first = next(iter(JOBS))
    steps = steps_of(first)
    assert r"^v[0-9]+\.[0-9]+\.[0-9]+$" in run_text(first)
    outputs = JOBS[first].get("outputs", {})
    assert outputs and any("outputs" in v for v in outputs.values()), outputs
    env = yaml.safe_dump([s.get("env", {}) for s in steps])
    assert "github.event.release.tag_name" in env
    assert "inputs.tag" in env
    # The two sources travel through env, never inside the script text.
    for step in steps:
        assert "github.event.release.tag_name" not in step.get("run", "")
        assert "inputs.tag" not in step.get("run", "")


def test_every_later_checkout_uses_the_validated_tag_not_the_running_ref():
    first = next(iter(JOBS))
    refs = [
        step.get("with", {}).get("ref", "")
        for name, job in JOBS.items()
        if name != first
        for step in job.get("steps", [])
        if "checkout" in step.get("uses", "")
    ]
    assert refs, "no later job checks out the source"
    assert all(f"needs.{first}.outputs.tag" in ref for ref in refs), refs


def test_the_rebuild_uses_the_same_pins_and_the_same_pinned_image():
    pinned = [name for name in JOBS if "tools/build_dist.py" in run_text(name)]
    assert len(pinned) == 1, pinned
    env = yaml.safe_dump(
        [s.get("env", {}) for s in steps_of(pinned[0])]
        + [JOBS[pinned[0]].get("env", {})]
    )
    assert "PIP_CONSTRAINT" in env and "constraints-dev.txt" in env
    matrix_jobs = [
        (name, job)
        for name, job in JOBS.items()
        if job.get("strategy", {}).get("matrix", {}).get("arch")
    ]
    assert len(matrix_jobs) == 1
    name, job = matrix_jobs[0]
    assert job["strategy"]["matrix"]["arch"] == ["x86_64", "aarch64"]
    assert "tools/build_linux_wheel.py" in run_text(name)
    assert job["runs-on"] == RUNS_ON
    digest = re.search(r"gcc@sha256:[0-9a-f]{64}", yaml.safe_dump(job))
    assert digest and digest.group(0) == BUILD_IMAGE


def test_a_final_job_compares_every_rebuilt_file_on_its_own():
    last = list(JOBS)[-1]
    assert JOBS[last]["needs"] == [n for n in JOBS if n != last]
    assert any("download-artifact" in s.get("uses", "") for s in steps_of(last))
    step = next(
        s for s in steps_of(last) if "tools/check_rebuild.py" in s.get("run", "")
    )
    text = step["run"]
    env = yaml.safe_dump([step.get("env", {}), JOBS[last].get("env", {})])
    assert "--rebuilt" in text
    assert "--project ildan-keysteward" in text
    for flag in ("--version", "--repo"):
        match = re.search(flag + r'\s+"\$([A-Z_]+)"', text)
        assert match, text
        assert match.group(1) in env
    # Independence: the run shares nothing with the release run that built
    # the files being compared.
    assert "run-id" not in FILE_TEXT


def test_it_also_starts_when_the_release_workflow_finishes():
    run = TRIGGERS["workflow_run"]
    assert run["workflows"] == [RELEASE["name"]]
    assert run["types"] == ["completed"]


def test_a_failed_release_run_starts_no_rebuild():
    first = next(iter(JOBS))
    job_if = JOBS[first]["if"]
    assert "github.event.workflow_run.conclusion" in job_if
    assert "'success'" in job_if
    step_env = yaml.safe_dump([s.get("env", {}) for s in steps_of(first)])
    assert "github.event.workflow_run.head_branch" in step_env
    for _, job in JOBS.items():
        for step in job.get("steps", []):
            assert "workflow_run" not in step.get("run", "")


def test_the_two_pip_checks_cover_this_file_by_construction():
    # tests/test_registry_release.py parametrizes over every *.yml in the
    # workflows folder, so this file is already covered once it exists; this
    # test only records that expectation.
    assert "rebuild-check.yml" in sorted(
        p.name for p in (REPO / ".github" / "workflows").glob("*.yml")
    )
