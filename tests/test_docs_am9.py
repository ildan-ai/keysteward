"""The release documents say what 0.2.0 changes: one approval, no vault isolation claim.

These read the documents as data, so a later edit that drops a stated control fails
here. Every assertion message names the file and the missing or offending text.
"""

import re
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

DOCUMENTS = ["README.md", "docs/quickstart.md", "docs/threat-model.md"]


def text(name: str) -> str:
    return (REPO / name).read_text()


def sentences(body: str) -> list[str]:
    """Sentences as the documents write them: split on a period plus a space, and lines."""
    parts = re.split(r"\. |\n", body)
    return [p.strip() for p in parts if p.strip()]


def changelog_entry(lines: list[str], new: int) -> str:
    """The text of the changelog section that starts at the line index `new`."""
    end = next(
        (i for i in range(new + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )
    return "\n".join(lines[new:end])


def section(body: str, heading: str) -> str:
    """The text under one `## ` heading, up to the next `## ` heading."""
    lines = body.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == heading)
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    return "\n".join(lines[start + 1 : end])


@pytest.mark.parametrize("name", DOCUMENTS)
def test_each_document_says_consent_at_kickoff(name):
    assert "consent at kickoff" in text(name).lower(), (
        f"{name}: no `consent at kickoff`"
    )


ONE_APPROVAL_WORDS = ("14 hours", "approval", "no person", "default")


@pytest.mark.parametrize("name", DOCUMENTS)
def test_each_document_states_one_approval_opens_every_service_for_14_hours(name):
    body = text(name)
    hit = [
        s
        for s in sentences(body)
        if all(w.lower() in s.lower() for w in ONE_APPROVAL_WORDS)
    ]
    assert hit, f"{name}: no sentence states the 14 hour default with no person present"
    if name in ("README.md", "docs/quickstart.md"):
        assert "max_hours = 8" in body, f"{name}: no `max_hours = 8` lower cap"


def unnegated_vault_isolation(body: str) -> list[str]:
    """Sentences that claim vault isolation without a negation word."""
    bad = []
    for s in sentences(body):
        low = s.lower()
        if (
            "vault" in low
            and "isolat" in low
            and not any(w in low for w in ("not", "no ", "never", "cannot"))
        ):
            bad.append(s)
    return bad


@pytest.mark.parametrize("name", DOCUMENTS)
def test_each_document_does_not_claim_vault_isolation(name):
    body = text(name)
    assert "not vault isolation" in body.lower(), f"{name}: no `not vault isolation`"
    bad = unnegated_vault_isolation(body)
    assert not bad, f"{name}: unnegated vault isolation claim: {bad}"
    if name in ("README.md", "docs/quickstart.md"):
        assert "dedicated vault" in body, f"{name}: no `dedicated vault`"


FORBIDDEN = ["human in the loop", "no attestations"]


@pytest.mark.parametrize(
    "name",
    DOCUMENTS + ["CHANGELOG.md"],
)
def test_no_document_carries_a_retired_false_claim(name):
    body = text(name)
    for phrase in FORBIDDEN:
        assert phrase not in body.lower(), f"{name}: contains `{phrase}`"


def test_the_readme_explains_which_services_get_the_key():
    body = text("README.md")
    scope = section(body, "## Which services give the key to a program")
    for word in ("get_services", "R3", "R4"):
        assert word in scope, f"README.md: `{word}` missing under the services heading"


def test_the_readme_tells_how_to_verify_a_release():
    body = text("README.md")
    verify = section(body, "## Verify a release")
    for word in (
        "gh attestation verify",
        "https://pypi.org/integrity/ildan-keysteward/",
        "sha256sum",
        "rebuild-check.yml",
    ):
        assert word in verify, f"README.md: `{word}` missing under Verify a release"
    assert "no third-party rebuild" in verify.lower(), (
        "README.md: no `no third-party rebuild` under Verify a release"
    )


COMPARISON_NAMES = ["agent-secret", "agentcordon", "aquaman", "keyferryx", "secretless"]
ROW_BANNED = ("weaker", "worse", "better", "insecure", "unsafe", "first", "only")


def comparison_rows() -> list[str]:
    """The rows of the comparison table: lines of three cells that are not the header."""
    lines = [
        ln
        for ln in text("README.md").splitlines()
        if ln.startswith("|") and ln.count("|") == 4
    ]
    return [
        ln
        for ln in lines
        if ln.replace("|", "").replace("-", "").strip() and "Project" not in ln
    ]


def first_cell_link(row: str) -> str:
    return row.split("|")[1]


def test_the_comparison_table_holds_the_five_new_rows_in_order():
    rows = comparison_rows()
    assert len(rows) == 13, f"README.md: comparison table has {len(rows)} rows, not 13"
    links = [first_cell_link(row) for row in rows]
    new = [i for i, cell in enumerate(links) if "](https://" in cell]
    found = [name for name in COMPARISON_NAMES for i in new if f"[{name}]" in links[i]]
    seen = []
    for i in new:
        for name in COMPARISON_NAMES:
            if f"[{name}]" in links[i] and name not in seen:
                seen.append(name)
    assert seen == COMPARISON_NAMES, (
        f"README.md: new rows in order {seen}, expected {COMPARISON_NAMES}"
    )
    found = [i for i in new if any(f"[{n}]" in links[i] for n in COMPARISON_NAMES)]
    assert all(i >= 8 for i in found), "README.md: a new row sits before the eighth row"
    for i in found:
        low = rows[i].lower()
        bad = [w for w in ROW_BANNED if w in low]
        assert not bad, f"README.md: comparison row carries {bad}: {rows[i]}"


def test_the_readme_names_the_request_command_and_the_proxy():
    body = text("README.md")
    for word in ("keysteward request", "key-broker-request", "proxy"):
        assert word in body, f"README.md: `{word}` missing"
    commands = [
        ln for ln in body.splitlines() if ln.startswith("| `keysteward request`")
    ]
    assert commands, "README.md: no Commands row for `keysteward request`"


def test_the_quickstart_shows_the_new_config_and_the_kernel_floor():
    body = text("docs/quickstart.md")
    for word in ("get_services", "[proxy.", "[sanctioned.", "agent_programs"):
        assert word in body, f"docs/quickstart.md: `{word}` missing"
    hit = [s for s in sentences(body) if "6.5" in s and "kernel" in s.lower()]
    assert hit, "docs/quickstart.md: no sentence names the Linux 6.5 kernel floor"


def toml_blocks(body: str) -> list[list[str]]:
    """The lines of every fenced ```toml block."""
    blocks = []
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == "```toml":
            block = []
            for inner in lines[i + 1 :]:
                if inner.strip() == "```":
                    break
                block.append(inner)
            blocks.append(block)
    return blocks


def test_no_toml_block_writes_the_old_bare_sanctioned_table():
    body = text("docs/quickstart.md")
    for block in toml_blocks(body):
        assert "[sanctioned]" not in block, (
            f"docs/quickstart.md: a toml block still holds the bare [sanctioned] header: "
            f"{block}"
        )


def test_the_threat_model_names_the_new_am9_risks():
    body = text("docs/threat-model.md")
    for number in range(1, 7):
        risk = f"R262.Am9.{number}"
        assert risk in body, f"docs/threat-model.md: `{risk}` missing"
    hit = [
        s
        for s in sentences(body)
        if "ancestor" in s.lower() and "untested" in s.lower()
    ]
    assert hit, (
        "docs/threat-model.md: no sentence calls the macOS ancestor bracket untested"
    )


RETIRED: dict[str, tuple[str, ...]] = {
    "README.md": (
        "hands each one only to a program you listed",
        "returns the value to a listed program",
        "is what is new here",
        "since the combination in the paragraph above is the point",
        "A password manager, a secrets store, a network proxy or a replacement",
        "Status: 0.1.0",
    ),
    "docs/threat-model.md": (
        "Starts only in a plain terminal. It refuses when an agent marker is in the "
        "environment.",
        "On an older kernel and on macOS, the creation time is compared before and after",
        "The refusal to start inside an agent session reads environment markers, so a "
        "launcher that removes them is not refused by it.",
        "It applies to the macOS and Linux layers of 0.1.",
    ),
    "docs/quickstart.md": (
        "Windows does not serve in 0.1.0",
        'my-llm-cli = "/home/example/bin/my-llm-cli"',
    ),
}


def retired_found(name: str, body: str) -> list[str]:
    """The retired strings for one file that still sit in its text."""
    return [s for s in RETIRED.get(name, ()) if s in body]


@pytest.mark.parametrize("name", sorted(RETIRED))
def test_no_retired_sentence_remains(name):
    left = retired_found(name, text(name))
    assert not left, f"{name}: retired text still present: {left}"


@pytest.mark.parametrize("name", sorted(RETIRED))
def test_the_retired_matcher_sees_every_retired_string(name):
    body = "\n".join(RETIRED[name])
    assert retired_found(name, body) == list(RETIRED[name]), (
        f"{name}: the retired matcher missed a string of its own list"
    )


def test_the_vault_check_flags_an_old_style_vault_sentence():
    bad = unnegated_vault_isolation("A dedicated vault isolates the other vaults.")
    assert bad, "the vault check does not flag an old style vault isolation sentence"


def test_the_release_version_is_0_2_0_everywhere_it_is_stated():
    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["version"] == "0.2.0", "pyproject.toml: version is not 0.2.0"
    changelog = text("CHANGELOG.md")
    lines = changelog.splitlines()
    new = next(i for i, ln in enumerate(lines) if ln.strip() == "## [0.2.0]")
    old = next(i for i, ln in enumerate(lines) if ln.strip() == "## [0.1.0]")
    assert new < old, "CHANGELOG.md: the 0.2.0 section is not before the 0.1.0 section"
    entry = changelog_entry(lines, new)
    for word in (
        "proxy",
        "get_services",
        "6.5",
        "agent_programs",
        "provenance",
        "rebuild",
    ):
        assert word in entry, f"CHANGELOG.md: `{word}` missing from the 0.2.0 section"
    hit = [s for s in sentences(entry) if "14 hours" in s and "default" in s.lower()]
    assert hit, "CHANGELOG.md: the 0.2.0 section does not say max_hours defaults to 14"
