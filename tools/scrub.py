#!/usr/bin/env python3
"""Scrub a tree, a wheel, an sdist or the whole git history for what must not ship.

    scrub.py [--terms FILE] [--history] [--diff REV] [--wheel FILE] [--sdist FILE] [PATH ...]

A member that is not text (a native executable) is scanned through its printable
strings. Built-in rules catch home-directory paths, decision-record references and
secret-looking tokens everywhere, and dashes, banned words and hashtags in
markdown. `--terms` adds a private list (one literal or `re:` pattern per
line, `#` starts a comment) that is kept outside this repository, so the list
itself is never published. Findings print the place and the rule, never the
matched text. Exit status 0 clean, 1 findings, 2 bad usage.

`--history` reads every commit message and every blob reachable from any ref,
so a term committed and removed in a later commit is still found. `--diff REV`
reads only the lines added since REV and misses exactly that case; it is the
cheap check for a push and never a substitute for `--history`.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Tuple

Finding = Tuple[str, int, str]

# (rule name, pattern). Applied to every text file.
BUILTIN_RULES: List[Tuple[str, "re.Pattern[str]"]] = [
    (
        "home-path",
        re.compile(r"/(?:Users|home)/(?!runner\b|user\b|example\b)[A-Za-z0-9._-]+/"),
    ),
    ("internal-record", re.compile(r"\bADR-\d{4}\b")),
    (
        "secret-token",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,})\b"
        ),
    ),
]

MARKDOWN_RULES: List[Tuple[str, "re.Pattern[str]"]] = [
    ("dash", re.compile("[–—]")),
    (
        "banned-word",
        re.compile(
            r"\b(?:leverag\w*|delv\w*|robust\w*|tapestry|multifaceted|paradigm\w*|synergy|holistic\w*"
            r"|navigate the complexities|rapidly evolving landscape|it's important to note|great post)\b",
            re.IGNORECASE,
        ),
    ),
    ("hashtag", re.compile(r"(?<![\w&/#])#[A-Za-z][A-Za-z0-9_]*")),
]


def load_terms(path: Optional[str]) -> List[Tuple[str, "re.Pattern[str]"]]:
    if not path:
        return []
    rules: List[Tuple[str, "re.Pattern[str]"]] = []
    for number, raw in enumerate(Path(path).read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        body = line[3:] if line.startswith("re:") else re.escape(line)
        try:
            rules.append((f"private-term-{number}", re.compile(body, re.IGNORECASE)))
        except re.error:
            raise SystemExit(
                f"scrub: line {number} of the terms file is not a valid pattern"
            )
    return rules


def scan_text(
    label: str,
    text: str,
    rules: Iterable[Tuple[str, "re.Pattern[str]"]],
    markdown: bool,
) -> Iterator[Finding]:
    active = list(rules) + (MARKDOWN_RULES if markdown else [])
    fenced = False
    for number, line in enumerate(text.splitlines(), 1):
        if markdown and line.lstrip().startswith("```"):
            fenced = not fenced
        for name, pattern in active:
            if name == "hashtag" and fenced:
                continue
            if pattern.search(line):
                yield (label, number, name)


def decode(raw: bytes) -> Optional[str]:
    if b"\0" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


# A run of printable ASCII this long is a string worth reading in a binary file.
BINARY_STRING = re.compile(rb"[\x20-\x7e]{4,}")


def binary_strings(raw: bytes) -> str:
    """The printable runs of a binary member, one per line, as `strings` prints them."""
    return "\n".join(run.decode("ascii") for run in BINARY_STRING.findall(raw))


def is_markdown(name: str) -> bool:
    return name.lower().endswith(".md")


def scan_bytes(label: str, raw: bytes, rules) -> Iterator[Finding]:
    text = decode(raw)
    if text is not None:
        yield from scan_text(label, text, rules, is_markdown(label))
    else:
        # A native file in a wheel or an sdist is read through its strings, so a
        # term compiled into it is found as it would be in text.
        yield from scan_text(label, binary_strings(raw), rules, False)


def git(*args: str, cwd: str = ".") -> bytes:
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, check=True
    ).stdout


def scan_tree(paths: List[str], rules) -> Iterator[Finding]:
    for root in paths:
        base = Path(root)
        files = (
            [base]
            if base.is_file()
            else sorted(p for p in base.rglob("*") if p.is_file())
        )
        for path in files:
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            yield from scan_bytes(str(path), path.read_bytes(), rules)


def scan_wheel(path: str, rules) -> Iterator[Finding]:
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            yield from scan_bytes(f"{path}!{name}", archive.read(name), rules)


def scan_sdist(path: str, rules) -> Iterator[Finding]:
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if member.isfile():
                data = archive.extractfile(member)
                if data is not None:
                    yield from scan_bytes(f"{path}!{member.name}", data.read(), rules)


def scan_history(repo: str, rules) -> Iterator[Finding]:
    messages = git("log", "--all", "--format=%H%x00%B%x01", cwd=repo).decode(
        errors="replace"
    )
    for entry in messages.split("\x01"):
        sha, _, body = entry.strip("\n").partition("\0")
        if sha:
            yield from scan_text(f"commit {sha[:12]} message", body, rules, False)
    listing = git("rev-list", "--objects", "--all", cwd=repo).decode().splitlines()
    seen = set()
    for line in listing:
        sha, _, name = line.partition(" ")
        if not name or sha in seen:
            continue
        seen.add(sha)
        kind = git("cat-file", "-t", sha, cwd=repo).decode().strip()
        if kind == "blob":
            raw = git("cat-file", "blob", sha, cwd=repo)
            yield from scan_bytes(f"history blob {sha[:12]} ({name})", raw, rules)


def scan_diff(repo: str, rev: str, rules) -> Iterator[Finding]:
    patch = git("diff", "--unified=0", rev, cwd=repo).decode(errors="replace")
    current = "diff"
    for line in patch.splitlines():
        if line.startswith("+++ b/"):
            current = f"diff {line[6:]}"
        elif line.startswith("+") and not line.startswith("+++"):
            yield from scan_text(current, line[1:], rules, is_markdown(current))


def run(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--terms")
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--diff", metavar="REV")
    parser.add_argument("--wheel", action="append", default=[])
    parser.add_argument("--sdist", action="append", default=[])
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    if not (args.paths or args.history or args.diff or args.wheel or args.sdist):
        parser.error("nothing to scan")
    rules = BUILTIN_RULES + load_terms(args.terms)
    findings: List[Finding] = []
    findings += scan_tree(args.paths, rules)
    for wheel in args.wheel:
        findings += scan_wheel(wheel, rules)
    for sdist in args.sdist:
        findings += scan_sdist(sdist, rules)
    if args.history:
        findings += scan_history(args.repo, rules)
    if args.diff:
        findings += scan_diff(args.repo, args.diff, rules)
    for label, number, rule in findings:
        print(f"{label}:{number}: {rule}")
    print(f"scrub: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
