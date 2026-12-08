"""The release grows a provenance job: build attestations over the three artifact folders.

These read release.yml as data, so an edit that drops a control fails here. The job
must attest every file the GitHub release attaches, without gaining any publish
power: no environment, no secrets, and the publish job keeps its own shape.
"""

import re
from pathlib import Path
from typing import List

import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())

PERMISSIONS = {"id-token": "write", "attestations": "write", "contents": "read"}


def steps_of(job: str) -> List[dict]:
    return WORKFLOW["jobs"][job]["steps"]


def run_text(job: str) -> str:
    return "\n".join(s.get("run", "") for s in steps_of(job))


def downloads(job: str) -> List[tuple]:
    """Every (artifact name, path) the job downloads, trailing slash stripped."""
    pairs = []
    for step in steps_of(job):
        if "download-artifact" not in step.get("uses", ""):
            continue
        with_ = step.get("with", {})
        if "name" not in with_:
            continue
        pairs.append((with_["name"], str(with_.get("path", "")).rstrip("/")))
    return pairs


def attest_steps() -> List[dict]:
    return [
        s
        for s in steps_of("provenance")
        if re.search(r"actions/attest@[0-9a-f]{40}", s.get("uses", ""))
    ]


def test_provenance_sits_between_the_dist_checks_and_the_github_release():
    jobs = WORKFLOW["jobs"]
    assert "provenance" in jobs
    needs = jobs["provenance"]["needs"]
    assert "assemble" in needs
    assert "verify-dist" in needs
    assert "provenance" in jobs["github-release"]["needs"]


def test_provenance_holds_only_attestation_permissions_and_no_secrets():
    job = WORKFLOW["jobs"]["provenance"]
    assert job["permissions"] == PERMISSIONS
    assert "environment" not in job
    body = yaml.safe_dump(job)
    assert "secrets." not in body


def test_one_attest_step_names_the_subject_folders_the_release_uses():
    found = attest_steps()
    assert len(found) == 1
    step = found[0]
    assert step.get("id") == "attest"
    subject = str(step.get("with", {}).get("subject-path", ""))
    assert "dist/" in subject
    assert "sbom/" in subject
    assert "digests/" in subject
    # The job must hold the same three folders the github-release job attaches,
    # downloaded under the same names and paths.
    assert set(downloads("provenance")) >= {("dist", "dist"), ("sbom", "sbom")}
    assert ("launcher-digests", "digests") in downloads("provenance")
    assert set(downloads("provenance")) == set(downloads("github-release"))


def test_the_check_after_attestation_takes_the_bundle_through_an_env_variable():
    steps = steps_of("provenance")
    index = next(i for i, s in enumerate(steps) if s is attest_steps()[0])
    after = [
        s
        for s in steps[index + 1 :]
        if "tools/check_attestation.py" in s.get("run", "")
    ]
    assert len(after) == 1
    step = after[0]
    assert step["env"]["BUNDLE"] == "${{ steps.attest.outputs.bundle-path }}"
    text = step["run"]
    for folder in ("dist", "sbom", "digests"):
        assert folder in text
    assert "--expect 7" in text
    # Nothing is expanded inside the script; every value arrives through env.
    assert "${{" not in text


def test_the_publish_job_keeps_its_own_permissions_and_needs():
    job = WORKFLOW["jobs"]["publish"]
    assert job["permissions"] == {"id-token": "write"}
    assert job["environment"]["name"] == "pypi"
    assert "provenance" not in job["needs"]
    assert job["needs"] == ["verify-dist", "precheck-registry", "fresh-wheels"]


def test_every_action_in_the_release_workflow_is_pinned_to_a_commit():
    bad = [
        f"{name}: {step['uses']}"
        for name, job in WORKFLOW["jobs"].items()
        for step in job.get("steps", [])
        if "uses" in step and not re.search(r"@[0-9a-f]{40}$", step["uses"])
    ]
    assert not bad, bad


def test_the_github_release_attaches_the_seven_attested_files():
    text = run_text("github-release")
    assert "gh release create" in text
    assert "dist/*" in text
    assert "sbom/*" in text
    assert "digests/*" in text
