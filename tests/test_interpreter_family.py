"""A listed script counts only when the interpreter running it is the one its first line names.

An interpreter handed another language's file does not run that file's program.
"""

import os
from pathlib import Path
from typing import Optional

import pytest

from keysteward.peer import base as pbase
from test_broker import FakeInspector

# What the kernel can report as the running file, and the flags that make each
# one acceptable on every other count.
RUNNING = {
    "python3": ("-I",),
    "python3.12": ("-I",),
    "Python": ("-I",),
    "bash": (),
    "sh": (),
    "dash": (),
    "zsh": ("-f",),
    "node": (),
    "ruby": (),
    "perl": (),
}

PYTHONS = {"python3", "python3.12", "Python"}

# The first line of a listed tool, and the running names that run its program.
# `/bin/sh` is a stand-in for bash or dash on the systems that serve.
FIRST_LINES = [
    ("#!/usr/bin/env python3", PYTHONS),
    ("#!/usr/bin/env python3.12", PYTHONS),
    ("#!/opt/p/venv/bin/python3 -I", PYTHONS),
    ("#!/usr/bin/env -S python3 -I", PYTHONS),
    ("#! /usr/bin/python3 -I", PYTHONS),
    ("#!/usr/bin/env -Spython3 -I", PYTHONS),
    ("#!/bin/sh", {"sh", "bash", "dash"}),
    ("#!/usr/bin/env sh", {"sh", "bash", "dash"}),
    ("#!/bin/bash", {"bash"}),
    ("#!/usr/bin/env -S bash -e", {"bash"}),
    ("#!/bin/dash", {"dash"}),
    ("#!/bin/zsh -f", {"zsh"}),
    ("#!/usr/bin/env node", {"node"}),
    ("#!/usr/local/bin/node", {"node"}),
    ("#!/usr/bin/ruby", {"ruby"}),
    ("#!/usr/bin/perl -w", {"perl"}),
]

UNSURE_FIRST_LINES = [
    b"",
    b"import sys\n",
    b"// a node file with no first line naming node\n",
    b"\xef\xbb\xbf#!/usr/bin/env python3\n",
    b"\x7fELF\x02\x01\x01\x00",
    b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01",
    b"#!\n",
    b"#!/usr/bin/env\n",
    b"#!/usr/bin/env -S\n",
    b"#!/usr/bin/env -i python3\n",
    b"#!/usr/bin/env -S -i python3\n",
    b"#!/usr/bin/env -S NAME=value python3\n",
    b"#!/usr/bin/env python3\r\n",
    b"#!/opt/p/ks-launch\n",
    # Longer than any kernel honours, so what the line names is not what ran it.
    b"#!/usr/bin/env -S python3 -I " + b"-u " * 2000 + b"\n",
    b"#!/" + b"a/" * 4000 + b"python3\n",
]


def listed(short_dir: Path, content: bytes, mode: int = 0o755) -> Path:
    tool = short_dir / "listed-tool"
    tool.write_bytes(content)
    tool.chmod(mode)
    return tool


def interpreter(short_dir: Path, name: str) -> str:
    exe = short_dir / name
    exe.write_text("")
    exe.chmod(0o755)
    return str(exe)


def proc(pid: int, ppid: int, exe: str, argv) -> pbase.ProcInfo:
    return pbase.ProcInfo(
        pid=pid,
        ppid=ppid,
        uid=os.getuid(),
        started=(1, pid),
        exec_path=exe,
        argv=tuple(argv),
        env_names=frozenset(),
    )


def judge(
    short_dir: Path, running: str, tool: Path, argument: Optional[Path] = None
) -> pbase.PeerVerdict:
    exe = interpreter(short_dir, running)
    argv = (exe, *RUNNING[running], str(argument or tool))
    inspector = FakeInspector((os.getuid(), 10), {10: proc(10, 1, exe, argv)})
    verifier = pbase.PeerVerifier(
        inspector,
        {"alpha": str(tool)},
        os.getuid(),
        interpreter_roots=(str(short_dir),),
    )
    return verifier.verify(None)


@pytest.mark.parametrize("running", sorted(RUNNING))
@pytest.mark.parametrize("line,accepted", FIRST_LINES)
def test_only_the_interpreter_the_first_line_names_runs_the_tool(
    short_dir, line, accepted, running
):
    tool = listed(short_dir, line.encode() + b"\nbody\n")
    verdict = judge(short_dir, running, tool)
    if running in accepted:
        assert verdict.tool == "alpha"
    else:
        assert verdict.tool is None and verdict.why == "interpreter-mismatch"


@pytest.mark.parametrize("running", ["python3", "bash", "sh", "zsh", "node"])
@pytest.mark.parametrize("content", UNSURE_FIRST_LINES)
def test_a_first_line_that_does_not_settle_the_interpreter_is_refused(
    short_dir, content, running
):
    verdict = judge(short_dir, running, listed(short_dir, content))
    assert verdict.tool is None and verdict.why == "interpreter-mismatch"


@pytest.mark.skipif(os.getuid() == 0, reason="root reads any file")
def test_a_listed_file_that_cannot_be_read_is_refused(short_dir):
    tool = listed(short_dir, b"#!/bin/bash\n", mode=0o111)
    assert judge(short_dir, "bash", tool).why == "interpreter-mismatch"


def test_a_first_line_with_no_newline_at_the_end_of_the_file_counts(short_dir):
    tool = listed(short_dir, b"#!/bin/bash")
    assert judge(short_dir, "bash", tool).tool == "alpha"


def test_a_symlink_to_the_tool_is_judged_by_the_file_it_names(short_dir):
    tool = listed(short_dir, b"#!/usr/bin/env python3\n")
    link = short_dir / "link"
    link.symlink_to(tool)
    assert judge(short_dir, "python3", tool, argument=link).tool == "alpha"
    assert judge(short_dir, "bash", tool, argument=link).why == "interpreter-mismatch"


def test_the_reason_word_is_on_the_closed_list():
    assert "interpreter-mismatch" in pbase.PATH_REASONS

