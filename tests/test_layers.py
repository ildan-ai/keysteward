"""One set of refusals, run on each peer layer that ships.

The verifier is shared; what differs per operating system is how process facts
are read. Each scenario that both layers share runs once with the macOS
argument-block reader and once with the Linux /proc reader, so a rule cannot hold
on one layer and not the other. A script run by an interpreter is matched by its
script argument on macOS only; Linux matches it through the launcher
(tests/test_launcher_walk.py).
"""

import os
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from keysteward.peer import base as pbase
from keysteward.peer import darwin as pdarwin
from keysteward.peer import launch as plaunch
from keysteward.peer import linux as plinux
from launcher_support import NS, write_launch_proc
from test_broker import FakeInspector, procargs_buffer, write_tool

INTERP = "/opt/p/python3"


def darwin_proc(pid: int, ppid: int, exe: str, argv: Tuple[str, ...], env=()):
    """A process as the macOS reader sees it: through a KERN_PROCARGS2 buffer."""
    raw = procargs_buffer(exe, argv, tuple(f"{n}=x" for n in env))
    parsed = pdarwin.parse_procargs(raw)
    assert parsed is not None
    read_argv, names, launcher = parsed
    return pbase.ProcInfo(
        pid=pid,
        ppid=ppid,
        uid=os.getuid(),
        started=(1, pid),
        exec_path=exe,
        argv=read_argv,
        env_names=names,
        launcher=launcher,
    )


def verdict_on(
    layer: str,
    tmp: Path,
    procs: Dict[int, Tuple[str, Tuple[str, ...], tuple, int]],
    sanctioned: Dict[str, str],
) -> Any:
    """procs maps pid to (exe, argv, env names, ppid); pid 10 is the peer."""
    if layer == "darwin":
        table = {
            pid: darwin_proc(pid, ppid, exe, argv, env)
            for pid, (exe, argv, env, ppid) in procs.items()
        }
        inspector: Any = FakeInspector((os.getuid(), 10), table)
    else:
        root = tmp / "proc"
        root.mkdir()
        for pid, (exe, argv, env, ppid) in procs.items():
            write_launch_proc(root, pid, exe=Path(exe), argv=argv, env=env, ppid=ppid)
        pin = plaunch.LauncherPin(
            path="/unused",
            digest="0" * 64,
            launcher=(0, 0),
            interpreter_path="/unused",
            interpreter=(0, 0),
            namespaces=NS,
        )

        class Peer:
            def __init__(self) -> None:
                self.inner = plinux.LinuxInspector(
                    proc_root=str(root),
                    pidfd_alive=lambda fd: True,
                    pidfd_supported=False,
                    pin=pin,
                )

            def walk_rules(self, sanctioned, uid):
                return self.inner.walk_rules(sanctioned, uid)

            def peer(self, conn):
                return (os.getuid(), 10)

            def info(self, pid):
                return self.inner.info(pid)

            def release(self):
                pass

        inspector = Peer()
    return pbase.PeerVerifier(inspector, sanctioned, os.getuid()).verify(None)


LAYERS = ["darwin", "linux"]


@pytest.mark.parametrize("layer", ["darwin"])
def test_a_sanctioned_program_run_directly_is_accepted(layer, short_dir):
    tool = write_tool(short_dir)
    procs = {10: (str(tool), (str(tool),), (), 1)}
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool == "example"


def test_a_sanctioned_program_run_directly_is_refused_on_linux(short_dir):
    """Linux counts a native program only when the launcher started it."""
    tool = write_tool(short_dir)
    procs = {10: (str(tool), (str(tool),), (), 1)}
    verdict = verdict_on("linux", short_dir, procs, {"example": str(tool)})
    assert verdict.tool is None and verdict.why == "native-direct"


@pytest.mark.parametrize("layer", ["darwin"])
def test_a_sanctioned_script_under_an_interpreter_is_accepted_through_a_child(
    layer, short_dir
):
    tool = write_tool(short_dir)
    procs = {
        10: (INTERP, ("python3", "/x/client"), (), 20),
        20: (INTERP, (INTERP, "-I", str(tool)), (), 1),
    }
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool == "example"


@pytest.mark.parametrize("layer", ["darwin"])
@pytest.mark.parametrize(
    "variable",
    [
        "PYTHONPATH",
        "PYTHONPYCACHEPREFIX",
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GCONV_PATH",
        "LOCPATH",
        "NLSPATH",
    ],
)
def test_an_injection_variable_in_a_counted_process_is_refused(
    layer, variable, short_dir
):
    tool = write_tool(short_dir)
    procs = {10: (str(tool), (str(tool),), (variable,), 1)}
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool is None
    clean = {10: (str(tool), (str(tool),), (), 1)}
    (short_dir / "c").mkdir()
    assert verdict_on(layer, short_dir / "c", clean, {"example": str(tool)}).tool


@pytest.mark.parametrize("layer", ["darwin"])
@pytest.mark.parametrize("flag", ["-c", "-m", "-X"])
def test_an_interpreter_flag_that_runs_other_code_is_refused(layer, flag, short_dir):
    tool = write_tool(short_dir)
    procs = {10: (INTERP, ("python3", flag, str(tool)), (), 1)}
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool is None


@pytest.mark.parametrize("layer", LAYERS)
def test_a_program_not_on_the_list_is_refused(layer, short_dir):
    tool = write_tool(short_dir)
    other = write_tool(short_dir, "other-tool")
    procs = {10: (str(other), (str(other),), (), 1)}
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool is None


@pytest.mark.parametrize("layer", LAYERS)
def test_a_sanctioned_file_others_can_write_is_refused(layer, short_dir):
    tool = write_tool(short_dir)
    tool.chmod(0o777)
    procs = {10: (str(tool), (str(tool),), (), 1)}
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool is None


@pytest.mark.parametrize("layer", LAYERS)
def test_a_sanctioned_program_beyond_the_ancestor_depth_is_refused(layer, short_dir):
    tool = write_tool(short_dir)
    hop = write_tool(short_dir, "hop")
    procs = {10 + i: (str(hop), ("hop",), (), 11 + i) for i in range(6)}
    procs[16] = (str(tool), (str(tool),), (), 1)
    assert verdict_on(layer, short_dir, procs, {"example": str(tool)}).tool is None
