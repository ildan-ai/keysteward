"""A refused caller on the path-judged layers (macOS, Windows) gets a reason in the log.

The reason is one word from a closed list. It never names an argument, a variable,
a path or a value, and the caller still gets the bare `peer-refused`.
"""

import os
from typing import List

import pytest

from keysteward.peer import base as pbase
from test_broker import FakeInspector, Rig, write_tool

POOL = "/opt/p"
PY = f"{POOL}/python3"
SENTINEL = "sentinel-value-0xA1B2C3"


def process(pid, ppid, path, argv, env=(), launcher=None):
    extra = {} if launcher is None else {"launcher": launcher}
    return pbase.ProcInfo(
        **extra,
        pid=pid,
        ppid=ppid,
        uid=os.getuid(),
        started=(1, pid),
        exec_path=path,
        argv=tuple(argv),
        env_names=frozenset(env),
    )


def judged(tool, procs):
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"alpha": str(tool)}, os.getuid())
    return verifier, verifier.verify(None)


def one_process(short_dir, exe, argv, env=()):
    tool = write_tool(short_dir)
    argv = [str(tool) if part == "TOOL" else part for part in argv]
    return judged(tool, {10: process(10, 1, exe, argv, env)})[1]


@pytest.mark.parametrize(
    "argv, why",
    [
        # How the program was started
        ([PY, "-m", "TOOL"], "interpreter-flag"),
        ([PY, "-c", "TOOL"], "interpreter-flag"),
        ([PY, "-I", "-m", "TOOL"], "interpreter-flag"),
        ([PY, "TOOL"], "not-isolated"),
        ([PY, "-u", "TOOL"], "not-isolated"),
        ([PY, "-I", "relative/tool"], "script-path"),
        (["-bash", "TOOL"], "login-shell"),
    ],
)
def test_a_refused_start_names_how_it_was_started(short_dir, argv, why):
    exe = "/opt/p/bash" if argv[0] == "-bash" else PY
    verdict = one_process(short_dir, exe, argv)
    assert not verdict.allowed
    assert verdict.why == why


def test_an_interpreter_outside_the_pinned_folders_is_named(short_dir):
    verdict = one_process(
        short_dir, "/srv/u/bin/python3", ["/srv/u/bin/python3", "-I", "TOOL"]
    )
    assert verdict.why == "interpreter-untrusted"


def test_an_injection_variable_is_named_without_its_name_or_value(short_dir):
    verdict = one_process(
        short_dir, PY, [PY, "-I", "TOOL"], env=["PYTHONPATH", f"X{SENTINEL}"]
    )
    assert verdict.why == "env"


def test_a_chain_with_no_listed_program_says_so(short_dir):
    verdict = one_process(short_dir, "/bin/sleep", ["sleep", "30"])
    assert not verdict.allowed
    assert verdict.why == "not-listed"


def test_a_caller_of_another_user_says_so_in_the_same_word(short_dir):
    tool = write_tool(short_dir)
    inspector = FakeInspector((os.getuid() + 1, 10), {10: process(10, 1, PY, [PY])})
    verifier = pbase.PeerVerifier(inspector, {"alpha": str(tool)}, os.getuid())
    assert verifier.verify(None).why == "not-listed"


def test_a_caller_whose_facts_cannot_be_read_says_unreadable(short_dir):
    tool = write_tool(short_dir)
    inspector = FakeInspector((os.getuid(), 10), {})
    verifier = pbase.PeerVerifier(inspector, {"alpha": str(tool)}, os.getuid())
    assert verifier.verify(None).why == "unreadable"


def test_a_chain_longer_than_the_walk_says_depth(short_dir):
    tool = write_tool(short_dir)
    procs = {n: process(n, n + 1, "/bin/sleep", ["sleep"]) for n in range(10, 80)}
    inspector = FakeInspector((os.getuid(), 10), procs)
    verifier = pbase.PeerVerifier(inspector, {"alpha": str(tool)}, os.getuid())
    assert verifier.verify(None).why == "depth"


def test_a_hint_only_step_does_not_end_the_walk(short_dir):
    """A relative-path hint on the caller still lets a listed ancestor match."""
    tool = write_tool(short_dir)
    procs = {
        10: process(10, 11, PY, [PY, "-I", "relative/tool"]),
        11: process(11, 1, PY, [PY, "-I", str(tool)]),
    }
    verdict = judged(tool, procs)[1]
    assert verdict.allowed and verdict.tool == "alpha"


def test_an_allowed_caller_carries_no_reason(short_dir):
    verdict = one_process(short_dir, PY, [PY, "-I", "TOOL"])
    assert verdict.allowed and verdict.why is None


def test_the_reasons_are_a_closed_list_that_holds_no_caller_text(short_dir):
    seen = set()
    for argv in (
        [PY, "-m", "TOOL", SENTINEL],
        [PY, "-c", SENTINEL],
        [PY, SENTINEL],
        [SENTINEL],
    ):
        verdict = one_process(short_dir, PY, argv, env=[SENTINEL])
        seen.add(verdict.why)
        assert SENTINEL not in repr(verdict)
    assert seen <= set(pbase.PATH_REASONS)


# ---------------------------------------------------------- the log and the reply


@pytest.fixture
def rig(short_dir):
    made: List[Rig] = []

    def build(verifier, **kwargs) -> Rig:
        built = Rig(short_dir, verifier, name=f"reason{len(made)}", **kwargs)
        made.append(built)
        return built

    yield build
    for built in made:
        built.server.stop()


def test_the_log_gets_the_reason_and_the_caller_gets_the_bare_refusal(short_dir, rig):
    tool = write_tool(short_dir)
    argv = [PY, "-m", str(tool), SENTINEL]
    verifier, _ = judged(tool, {10: process(10, 1, PY, argv, env=["PYTHONPATH"])})
    built = rig(verifier)
    answer = built.get("ALPHA_API_KEY")
    assert answer == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith("tool=none result=peer-refused why=env session=-")
    assert SENTINEL not in "\n".join(built.lines)
    assert str(tool) not in "\n".join(built.lines)


def test_the_log_names_the_flag_when_no_variable_is_set(short_dir, rig):
    tool = write_tool(short_dir)
    verifier, _ = judged(
        tool, {10: process(10, 1, PY, [PY, "-m", str(tool), SENTINEL])}
    )
    built = rig(verifier)
    assert built.get("ALPHA_API_KEY") == {"ok": False, "code": "peer-refused"}
    assert built.lines[-1].endswith(
        "tool=none result=peer-refused why=interpreter-flag session=-"
    )
    assert SENTINEL not in "\n".join(built.lines)
