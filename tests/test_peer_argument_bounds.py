"""A path taken from a peer's argument vector is bounded before it is resolved.

Resolving a long path made of many short names takes time that grows with the
square of its length, and the vector of a peer is its own to write.
"""

import os
import time
from pathlib import Path
from typing import List

import pytest

from launcher_support import Machine, write_launch_proc
from test_broker import proc, verifier_for, write_tool
from test_launcher_walk import verdict_of  # noqa: F401

LIMIT = 4096
# Many short names: the shape that makes a resolve slow.
LONG_PATH = "/a" * 300_000


@pytest.fixture
def resolved(monkeypatch: pytest.MonkeyPatch) -> List[int]:
    """The length of every path handed to the resolver."""
    lengths: List[int] = []
    real = os.path.realpath

    def spy(path, *args, **kwargs):
        lengths.append(len(os.fspath(path)))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", spy)
    return lengths


@pytest.fixture
def machine(short_dir: Path) -> Machine:
    return Machine(short_dir)


def test_a_long_script_argument_is_never_resolved(short_dir, resolved):
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", LONG_PATH))}
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed
    assert resolved and max(resolved) <= LIMIT


def test_a_script_argument_within_the_bound_is_still_resolved(short_dir, resolved):
    tool = write_tool(short_dir)
    link = short_dir / "link"
    link.symlink_to(tool)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", str(link)))}
    verdict = verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None)
    assert verdict.tool == "my-llm-cli"
    assert max(resolved) <= LIMIT


def test_a_long_script_argument_is_judged_quickly(short_dir):
    tool = write_tool(short_dir)
    procs = {10: proc(10, 1, "/opt/p/python3", ("/opt/p/python3", "-I", LONG_PATH))}
    began = time.monotonic()
    assert not verifier_for(procs, {"my-llm-cli": str(tool)}).verify(None).allowed
    assert time.monotonic() - began < 1.0


def test_a_long_script_argument_of_an_interpreter_is_never_resolved(machine, resolved):
    write_launch_proc(
        machine.proc,
        10,
        exe=machine.interpreter,
        argv=("python3", LONG_PATH),
        ppid=1,
    )
    assert verdict_of(machine).tool is None
    assert resolved and max(resolved) <= LIMIT


def test_a_long_launcher_argument_is_refused_without_a_resolve(machine, resolved):
    machine.honest_chain(launcher_argv=(str(machine.launcher), LONG_PATH))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"
    assert resolved and max(resolved) <= LIMIT


def test_a_long_relative_launcher_argument_is_refused_without_a_resolve(
    machine, resolved
):
    machine.honest_chain(
        launcher_argv=(str(machine.launcher), "a/" * 300_000),
        launcher_cwd=str(machine.base / "bin"),
    )
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"
    assert resolved and max(resolved) <= LIMIT
