"""The scrub tool: tree, wheel, sdist and history, with positive controls."""

import importlib.util
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import List

import pytest

from test_broker import REPO

spec = importlib.util.spec_from_file_location("scrub", REPO / "tools" / "scrub.py")
assert spec is not None and spec.loader is not None
scrub = importlib.util.module_from_spec(spec)
sys.modules["scrub"] = scrub
spec.loader.exec_module(scrub)

PUBLIC = [
    "src",
    "tests",
    "tools",
    "native",
    "docs",
    "governance",
    ".github",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "pyproject.toml",
]


def run_scrub(capsys, *argv: str):
    code = scrub.run(list(argv))
    return code, capsys.readouterr().out


def terms_file(tmp_path: Path, *terms: str) -> str:
    path = tmp_path / "terms.txt"
    path.write_text("# private list\n" + "\n".join(terms) + "\n")
    return str(path)


def test_the_tree_is_clean(capsys):
    existing = [p for p in PUBLIC if (REPO / p).exists()]
    code, out = run_scrub(capsys, *[str(REPO / p) for p in existing])
    assert code == 0, out


def test_the_wheel_and_the_sdist_are_clean(capsys, dist):
    code, out = run_scrub(
        capsys, "--wheel", str(dist["wheel"]), "--sdist", str(dist["sdist"])
    )
    assert code == 0, out


@pytest.mark.parametrize(
    ("kind", "text", "rule"),
    [
        ("operator path", "see " + "/Users" + "/jdoe/projects/notes\n", "home-path"),
        ("record reference", "per " + "AD" + "R-0123\n", "internal-record"),
    ],
)
def test_a_seeded_builtin_hit_fails_the_scan(capsys, tmp_path, kind, text, rule):
    (tmp_path / "file.txt").write_text(text)
    code, out = run_scrub(capsys, str(tmp_path))
    assert code == 1
    assert rule in out
    assert "jdoe" not in out and "0123" not in out


def test_a_malformed_pattern_in_the_terms_file_is_a_usage_error_not_a_traceback(
    tmp_path,
):
    terms = terms_file(tmp_path, "re:(unclosed")
    (tmp_path / "file.txt").write_text("x\n")
    with pytest.raises(SystemExit, match="line 2 of the terms file"):
        scrub.run(["--terms", terms, str(tmp_path / "file.txt")])


@pytest.mark.parametrize(
    ("kind", "term"),
    [("vault name", "Zeta-Vault"), ("service name", "ZETA_SVC_KEY")],
)
def test_a_seeded_private_term_fails_the_scan_and_is_not_echoed(
    capsys, tmp_path, kind, term
):
    (tmp_path / "file.txt").write_text(f"uses {term} here\n")
    terms = terms_file(tmp_path, term)
    code, out = run_scrub(capsys, "--terms", terms, str(tmp_path / "file.txt"))
    assert code == 1
    assert "private-term-2" in out
    assert term not in out


def test_a_seeded_term_in_a_wheel_and_an_sdist_is_found(capsys, tmp_path):
    wheel = tmp_path / "p-1-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("p/mod.py", "NAME = 'ZETA_SVC_KEY'\n")
    source = tmp_path / "mod.py"
    source.write_text("NAME = 'ZETA_SVC_KEY'\n")
    sdist = tmp_path / "p-1.tar.gz"
    with tarfile.open(sdist, "w:gz") as archive:
        archive.add(source, arcname="p-1/mod.py")
    terms = terms_file(tmp_path, "ZETA_SVC_KEY")
    code, out = run_scrub(capsys, "--terms", terms, "--wheel", str(wheel))
    assert code == 1 and "p/mod.py" in out
    code, out = run_scrub(capsys, "--terms", terms, "--sdist", str(sdist))
    assert code == 1 and "p-1/mod.py" in out


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def seeded_history(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "notes.txt").write_text("clean\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "first")
    (repo / "notes.txt").write_text("uses ZETA_SVC_KEY\n")
    git(repo, "commit", "-q", "-am", "add the term")
    (repo / "notes.txt").write_text("clean again\n")
    git(repo, "commit", "-q", "-am", "remove the term")
    return repo


def test_a_term_committed_and_removed_is_caught_by_history_and_missed_by_the_diff(
    capsys, tmp_path
):
    repo = seeded_history(tmp_path)
    terms = terms_file(tmp_path, "ZETA_SVC_KEY")
    code, _ = run_scrub(
        capsys, "--terms", terms, "--repo", str(repo), "--diff", "HEAD~2"
    )
    assert code == 0  # the diff-only scan sees only what the range ends with
    code, out = run_scrub(capsys, "--terms", terms, "--repo", str(repo), "--history")
    assert code == 1
    assert "history blob" in out


def test_a_term_in_a_commit_message_is_caught_by_history(capsys, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.txt").write_text("x\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "mentions ZETA_SVC_KEY")
    terms = terms_file(tmp_path, "ZETA_SVC_KEY")
    code, out = run_scrub(capsys, "--terms", terms, "--repo", str(repo), "--history")
    assert code == 1 and "message" in out


def public_markdown() -> List[Path]:
    return [
        p
        for root in PUBLIC
        if (REPO / root).exists()
        for p in (
            [REPO / root] if (REPO / root).is_file() else (REPO / root).rglob("*.md")
        )
        if p.suffix == ".md"
    ]


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("a — b\n", "dash"),
        ("a – b\n", "dash"),
        ("we leverage it\n", "banned-word"),
        ("a robust tool\n", "banned-word"),
        ("post #launch\n", "hashtag"),
    ],
)
def test_the_markdown_rules_catch_each_seeded_case(capsys, tmp_path, text, rule):
    (tmp_path / "doc.md").write_text(text)
    code, out = run_scrub(capsys, str(tmp_path))
    assert code == 1 and rule in out


def test_the_markdown_rules_leave_headings_and_code_alone(capsys, tmp_path):
    (tmp_path / "doc.md").write_text("# Heading\n\n```\n#!/bin/sh\n# comment\n```\n")
    code, out = run_scrub(capsys, str(tmp_path))
    assert code == 0, out


def test_the_public_markdown_passes_the_banned_word_and_dash_checks(capsys):
    files = public_markdown()
    code, out = run_scrub(capsys, *[str(f) for f in files]) if files else (0, "")
    assert code == 0, out


# -------- a native file is read through its strings --------

BINARY = b"\x7fELF\x00\x01\x00 compiled in: private-term-xyzzy \x00\x02" + bytes(64)
CLEAN_BINARY = b"\x7fELF\x00\x01\x00 nothing to see \x00\x02" + bytes(64)


def make_wheel(path: Path, member: bytes) -> str:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("pkg/native/tool", member)
        archive.writestr("pkg/__init__.py", "")
    return str(path)


def make_sdist(path: Path, member: bytes) -> str:
    source = path.parent / "member"
    source.write_bytes(member)
    with tarfile.open(path, "w:gz") as archive:
        archive.add(source, arcname="pkg-1/native/tool")
    return str(path)


def test_a_term_inside_a_binary_wheel_member_fails_the_scan(capsys, tmp_path):
    wheel = make_wheel(tmp_path / "x.whl", BINARY)
    code, out = run_scrub(
        capsys, "--terms", terms_file(tmp_path, "xyzzy"), "--wheel", wheel
    )
    assert code == 1 and "private-term-2" in out and "xyzzy" not in out


def test_a_term_inside_a_binary_sdist_member_fails_the_scan(capsys, tmp_path):
    sdist = make_sdist(tmp_path / "x.tar.gz", BINARY)
    code, out = run_scrub(
        capsys, "--terms", terms_file(tmp_path, "xyzzy"), "--sdist", sdist
    )
    assert code == 1 and "private-term-2" in out


def test_a_binary_member_with_no_term_passes_the_scan(capsys, tmp_path):
    wheel = make_wheel(tmp_path / "x.whl", CLEAN_BINARY)
    code, out = run_scrub(
        capsys, "--terms", terms_file(tmp_path, "xyzzy"), "--wheel", wheel
    )
    assert code == 0, out


def test_a_builtin_hit_inside_a_binary_member_fails_the_scan(capsys, tmp_path):
    member = b"\x7fELF\x00" + b"/Users" + b"/jdoe/projects/x" + bytes(32)
    code, out = run_scrub(capsys, "--wheel", make_wheel(tmp_path / "x.whl", member))
    assert code == 1 and "home-path" in out and "jdoe" not in out
