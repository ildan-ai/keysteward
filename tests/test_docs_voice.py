"""The documents and release tools keep a plain voice: no banned words, no dashes.

Voice rules hold over every file the release writes prose into. A missing file fails
with its name, so a file that a step forgot to create is caught here and not skipped.
"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

VOICE_FILES = [
    "README.md",
    "CHANGELOG.md",
    "docs/quickstart.md",
    "docs/threat-model.md",
    ".github/workflows/release.yml",
    ".github/workflows/rebuild-check.yml",
    "tools/check_rebuild.py",
    "tools/check_attestation.py",
]

MARKDOWN = ["README.md", "CHANGELOG.md", "docs/quickstart.md", "docs/threat-model.md"]

BANNED = [
    "leverag",
    "delve",
    "robust",
    "tapestry",
    "multifaceted",
    "paradigm",
    "synergy",
    "holistic",
    "navigate the complexities",
    "rapidly evolving landscape",
    "it's important to note",
]

DASHES = {"em dash": "\u2014", "en dash": "\u2013"}


def body_of(name: str) -> str:
    path = REPO / name
    assert path.is_file(), f"{name} is missing"
    return path.read_text()


def dashes(body: str) -> list[str]:
    """Each em or en dash in the text, named."""
    found = []
    for label, char in DASHES.items():
        if char in body:
            found.append(label)
    return found


def banned_words(body: str) -> list[str]:
    low = body.lower()
    return [word for word in BANNED if word in low]


def without_fenced_blocks(body: str) -> str:
    lines = body.splitlines()
    kept = []
    inside = False
    for ln in lines:
        if ln.strip().startswith("```"):
            inside = not inside
            continue
        if not inside:
            kept.append(ln)
    return "\n".join(kept)


def strip_inline_code(line: str) -> str:
    return re.sub(r"`[^`]*`", "", line)


def strip_urls(line: str) -> str:
    return re.sub(r"https?://\S*", "", line)


def hashtags(body: str) -> list[str]:
    """Hashtag hits: a # before a letter, outside fenced blocks, headings, code and URLs."""
    hits = []
    for ln in without_fenced_blocks(body).splitlines():
        if ln.lstrip().startswith("#"):
            continue
        clean = strip_urls(strip_inline_code(ln))
        if re.search(r"#[A-Za-z]", clean):
            hits.append(ln.strip())
    return hits


@pytest.mark.parametrize("name", VOICE_FILES, ids=lambda n: n)
def test_no_file_carries_an_em_or_en_dash(name):
    found = dashes(body_of(name))
    assert not found, f"{name}: carries a {found[0]}"


@pytest.mark.parametrize("name", MARKDOWN, ids=lambda n: n)
def test_no_markdown_file_carries_a_banned_word(name):
    found = banned_words(body_of(name))
    assert not found, f"{name}: banned word(s) {found}"


@pytest.mark.parametrize("name", MARKDOWN, ids=lambda n: n)
def test_no_markdown_file_carries_a_hashtag(name):
    found = hashtags(body_of(name))
    assert not found, f"{name}: hashtag-like text: {found}"


def test_the_voice_checks_flag_a_body_built_from_every_banned_form():
    sample = " ".join(
        [
            "a leverage of robust synergy",
            "delve into the tapestry",
            "a multifaceted paradigm",
            "a holistic view",
            "navigate the complexities",
            "the rapidly evolving landscape",
            "it's important to note",
            "one \u2014 two \u2013 three",
            "#" + "tag not a heading",
        ]
    )
    assert dashes(sample) == ["em dash", "en dash"]
    assert banned_words(sample), "the banned word check flags nothing"
    assert hashtags(sample), "the hashtag check flags nothing"
