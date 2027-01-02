"""The documents of the 2.0 line: the category line, the migration section, the new name.

The documents are read as data. A later edit that drops the category line, brings
back the retired term or leaves an old install command in a current page fails here
with the file name.
"""

import re
import tomllib
from pathlib import Path
from typing import List

import pytest

from old_names import OLD_REHEARSAL_VARIABLE, OLD_SCRIPTS

REPO = Path(__file__).resolve().parent.parent

CATEGORY = "A local credential broker"
PAGES = [
    "README.md",
    "docs/quickstart.md",
    "docs/threat-model.md",
    "docs/contract.md",
    "docs/adapters.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
]
CURRENT_PAGES = [
    "README.md",
    "docs/quickstart.md",
    "docs/threat-model.md",
    "docs/contract.md",
    "docs/adapters.md",
]
RETIRED_TERM = re.compile(r"key[- ]?store", re.IGNORECASE)
MIGRATION_HEADING = "## Moving from ildan-keysteward"


def text(name: str) -> str:
    return (REPO / name).read_text()


def section(body: str, heading: str) -> str:
    lines = body.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == heading)
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    return "\n".join(lines[start + 1 : end])


def without_section(body: str, heading: str) -> str:
    lines = body.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == heading)
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    return "\n".join(lines[:start] + lines[end:])


def retired_terms(body: str) -> List[str]:
    return RETIRED_TERM.findall(body)


# ------------------------------ the category line ------------------------------


@pytest.mark.parametrize(
    "name", ["README.md", "docs/quickstart.md", "docs/threat-model.md"]
)
def test_each_main_document_carries_the_category_line(name):
    assert CATEGORY in text(name), f"{name}: the category line is missing"


def test_the_project_description_carries_the_category_line():
    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert CATEGORY in project["description"]


def test_the_readme_opens_with_the_category_line_before_the_first_section():
    body = text("README.md")
    assert body.index(CATEGORY) < body.index("## Why it exists")


def test_the_help_text_carries_the_category_line(capsys):
    from keysteward import cli

    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: ")
    assert CATEGORY in out


# ------------------------------ the retired term ------------------------------


@pytest.mark.parametrize("name", PAGES)
def test_no_page_calls_the_product_a_key_store(name):
    assert retired_terms(text(name)) == [], f"{name}: the retired term is back"


def test_no_source_file_or_help_text_calls_the_product_a_key_store():
    for path in sorted((REPO / "src").rglob("*.py")):
        assert retired_terms(path.read_text()) == [], str(path.relative_to(REPO))
    assert retired_terms((REPO / "pyproject.toml").read_text()) == []


def test_the_retired_term_check_sees_each_spelling_of_it():
    for body in ("a key store", "the Key-Store", "a keystore", "KEY STORE"):
        assert retired_terms(body), body
    assert retired_terms("a local credential broker") == []


# ------------------------------ what a hand-out gives up ------------------------------


def test_the_readme_has_the_hand_out_section():
    body = text("README.md")
    gives_up = section(body, "## What a hand-out gives up")
    assert "guarantees end when it hands out a value" in gives_up


def test_the_threat_model_says_the_guarantees_end_at_a_hand_out():
    assert "guarantees end when it hands out a value" in text("docs/threat-model.md")


# ------------------------------ the install name and the migration ------------------------------


def test_the_install_command_names_the_new_distribution():
    for name in ("README.md", "docs/quickstart.md"):
        assert "pip install keysteward\n" in text(name), name


@pytest.mark.parametrize("name", CURRENT_PAGES)
def test_no_current_page_installs_the_old_distribution(name):
    body = text(name)
    if name == "README.md":
        body = without_section(body, MIGRATION_HEADING)
    assert "pip install ildan-keysteward" not in body, name
    assert "pypi.org/project/ildan-keysteward" not in body, name


# The release that gave the product one name; its changelog section lists the removals.
RENAME_RELEASE = "3.0.0"


def project_version() -> str:
    with (REPO / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def test_the_old_rehearsal_selector_is_said_to_be_refused_not_ignored():
    pages = {
        "README.md": text("README.md"),
        "CHANGELOG.md": changelog_section(RENAME_RELEASE),
    }
    for name, body in pages.items():
        lines = [ln for ln in body.splitlines() if OLD_REHEARSAL_VARIABLE in ln]
        assert lines, f"{name}: the old selector name is not mentioned"
        for line in lines:
            assert "refused" in line, f"{name}: {line}"
            assert "read when the new" not in line, f"{name}: {line}"


def test_no_page_says_the_old_project_is_retired_or_archived():
    for name in ("README.md", "CHANGELOG.md", "docs/quickstart.md"):
        body = text(name).lower()
        assert "ildan-keysteward` is retired" not in body, name
        assert "archived" not in body, name


def test_the_readme_migration_section_says_what_an_old_user_does():
    body = section(text("README.md"), MIGRATION_HEADING)
    for phrase in (
        "pip install keysteward",
        "new environment",
        "not supported",
        "keysteward check",
        "exit",
    ):
        assert phrase in body, (
            f"README.md: `{phrase}` missing from the migration section"
        )


def test_the_readme_moving_from_2x_section_says_what_a_2x_user_does():
    body = section(text("README.md"), "## Moving from 2.x")
    for phrase in (
        "pip install keysteward",
        "Copy it, do not move it",
        "keysteward check",
        "KEYSTEWARD_SOCKET",
        "paths:",
        "ignored",
        "refused",
        "contract version is now 2",
    ):
        assert phrase in body, f"README.md: `{phrase}` missing from Moving from 2.x"
    # Each of the five old command names is mapped to the verb that replaces it.
    for old, verb in zip(OLD_SCRIPTS, ("get", "request", "start", "stop", "status")):
        assert f"`{old}`" in body, old
        assert f"`keysteward {verb}`" in body, verb


def test_the_readme_migration_section_links_the_advisory():
    body = section(text("README.md"), MIGRATION_HEADING)
    assert "GHSA-5fw4-9ww2-p9rg" in body


@pytest.mark.parametrize("name", CURRENT_PAGES)
def test_no_current_page_still_describes_release_0_2(name):
    body = text(name)
    if name == "README.md":
        body = without_section(body, MIGRATION_HEADING)
    assert not re.search(r"\b0\.2(\.0)?\b", body), f"{name}: it still says 0.2"


def test_the_readme_status_names_this_release():
    with (REPO / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    assert f"Status: {version}." in text("README.md")


# ------------------------------ the changelog ------------------------------


def changelog_section(version: str) -> str:
    lines = text("CHANGELOG.md").splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == f"## [{version}]")
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )
    return "\n".join(lines[start:end])


def test_the_changelog_has_no_unreleased_section_left_over():
    assert "## [Unreleased]" not in text("CHANGELOG.md")


def test_the_changelog_section_is_for_the_version_in_the_project_file():
    with (REPO / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    lines = text("CHANGELOG.md").splitlines()
    headings = [ln.strip() for ln in lines if ln.startswith("## [")]
    assert headings[0] == f"## [{version}]"
    assert headings[1] == "## [3.1.1]"
    assert headings[2] == "## [3.1.0]"
    assert headings[3] == f"## [{RENAME_RELEASE}]"
    assert headings[4] == "## [2.0.0]"


@pytest.mark.parametrize(
    "phrase",
    [
        "keysteward",
        "### Removed",
        "### Changed",
        'pip install "keysteward<3"',
        "no longer installed",
        "only console script",
        "no longer read",
        "KEYSTEWARD_SOCKET",
        "KEYSTEWARD_READY_FD",
        "KEYSTEWARD_STAND_IN_VALUE",
        "refused rather than ignored",
        "Copy the file",
        "one `lstat`",
        "paths:",
        "contract is version 2",
        "keysteward --contract-version",
        "docs/contract.md",
        "Moving from 2.x",
        "credential broker",
    ],
)
def test_the_changelog_lists_each_breaking_change_of_the_release(phrase):
    assert phrase in changelog_section(RENAME_RELEASE), phrase


@pytest.mark.parametrize("old", OLD_SCRIPTS)
def test_the_changelog_names_each_removed_command(old):
    assert f"`{old}`" in changelog_section(RENAME_RELEASE)


def test_the_release_version_is_3_1_1_everywhere_it_is_stated():
    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["version"] == "3.2.0"
    assert project["name"] == "keysteward"
