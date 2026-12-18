"""The Linux walk over a fake /proc: an interpreter-run tool is matched only through the launcher.

Every case reads real files through symlinks, so the (device, inode) comparisons are
the ones the kernel would make. The cases that need the real kernel are in
test_launcher_native.py.
"""

import os
from pathlib import Path
from typing import Any, Optional

import pytest

from keysteward import peer as kpeer
from keysteward.peer import base as pbase
from keysteward.peer import launch as plaunch
from keysteward.peer import linux as plinux
from keysteward.peer import none as pnone
from launcher_support import OTHER_NS, Conn, Machine, write_launch_proc
from test_broker import FIVE, FakeInspector, Rig, write_tool


@pytest.fixture
def machine(short_dir: Path) -> Machine:
    return Machine(short_dir)


def verdict_of(machine: Machine, pid: int = 10, **kwargs: Any) -> pbase.PeerVerdict:
    return machine.verifier(**kwargs).verify(Conn(pid))


def test_a_client_under_the_launcher_running_the_sanctioned_script_is_matched(machine):
    machine.honest_chain()
    verdict = verdict_of(machine)
    assert verdict.tool == "tool" and verdict.why is None


# -------- L1: the launcher is its inode, not a path or a name --------


def test_a_copy_of_the_launcher_is_not_the_launcher(machine):
    machine.honest_chain(launcher_exe=machine.copy(machine.launcher, "ks-launch-copy"))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "no-launcher"


def test_a_link_to_the_genuine_launcher_is_matched(machine):
    link = machine.base / "stable-ks-launch"
    link.symlink_to(machine.launcher)
    machine.honest_chain(launcher_exe=link)
    assert verdict_of(machine).tool == "tool"


def test_a_hard_link_to_a_copy_is_a_different_file_from_the_launcher(machine):
    hard_copy = machine.base / "hard-copy"
    os.link(machine.copy(machine.launcher, "ks-launch-copy"), hard_copy)
    machine.honest_chain(launcher_exe=hard_copy)
    assert verdict_of(machine).why == "no-launcher"


def test_a_hard_link_to_the_genuine_launcher_is_the_launcher(machine):
    hard_genuine = machine.base / "hard-genuine"
    os.link(machine.launcher, hard_genuine)
    machine.honest_chain(launcher_exe=hard_genuine)
    assert verdict_of(machine).tool == "tool"


# -------- L4: the argument vector of an interpreter decides nothing --------


def test_an_interpreter_that_rewrote_its_argv_to_a_sanctioned_script_is_refused(
    machine,
):
    write_launch_proc(
        machine.proc,
        10,
        exe=machine.interpreter,
        argv=("python3", str(machine.script)),
        ppid=1,
    )
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "interpreter-direct"


def test_an_interpreter_run_by_hand_with_flags_is_refused_with_the_same_reason(
    machine,
):
    write_launch_proc(
        machine.proc,
        10,
        exe=machine.interpreter,
        argv=("python3", "-u", "-B", str(machine.script)),
        ppid=1,
    )
    assert verdict_of(machine).why == "interpreter-direct"


def test_a_launcher_run_on_a_file_that_is_not_sanctioned_is_refused(machine):
    other = machine.base / "bin" / "client-script"
    other.write_text("# not sanctioned\n")
    machine.honest_chain(held=other, launcher_argv=(str(machine.launcher), str(other)))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-script-unsanctioned"


# -------- L7: the held file and the argument vector must agree --------


def test_a_relative_path_and_a_symlinked_script_resolve_to_the_held_file(machine):
    link = machine.base / "bin" / "alias"
    link.symlink_to("tool")
    machine.honest_chain(
        launcher_argv=(str(machine.launcher), "alias"),
        launcher_cwd=str(machine.base / "bin"),
    )
    assert verdict_of(machine).tool == "tool"


def test_dot_dot_in_the_invoked_path_resolves(machine):
    machine.honest_chain(
        launcher_argv=(str(machine.launcher), "../bin/tool"),
        launcher_cwd=str(machine.base / "bin"),
    )
    assert verdict_of(machine).tool == "tool"


def test_an_argument_that_now_names_another_file_than_the_held_one_is_refused(machine):
    flipped = machine.base / "bin" / "flipped"
    hostile = machine.base / "bin" / "hostile"
    hostile.write_text("# hostile\n")
    flipped.symlink_to(hostile)
    machine.honest_chain(launcher_argv=(str(machine.launcher), str(flipped)))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_a_held_path_that_differs_from_the_sanctioned_path_is_refused(machine):
    decoy = machine.base / "bin" / "decoy"
    os.link(machine.script, decoy)
    # Same file, another name: the held path text and the sanctioned path disagree.
    machine.honest_chain(held=decoy, launcher_argv=(str(machine.launcher), str(decoy)))
    assert verdict_of(machine).why == "launcher-disagreement"


def test_a_launcher_with_no_held_file_is_unreadable(machine):
    machine.honest_chain()
    (machine.proc / "30" / "fd" / "9").unlink()
    assert verdict_of(machine).why == "unreadable"


# -------- L8: another user or mount namespace is never matched --------


def test_a_client_in_another_namespace_is_refused(machine):
    machine.honest_chain(client_ns=OTHER_NS)
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "namespace"


def test_a_launcher_in_another_namespace_is_refused(machine):
    machine.honest_chain(launcher_ns=OTHER_NS)
    assert verdict_of(machine).why == "namespace"


def test_the_namespace_comparison_is_what_refuses_a_forged_view(machine):
    """With the broker's pin set to the processes' own namespaces, the same tree matches."""
    machine.honest_chain(client_ns=OTHER_NS, tool_ns=OTHER_NS, launcher_ns=OTHER_NS)
    refused = verdict_of(machine)
    matched = verdict_of(machine, inspector=machine.inspector(machine.pin(OTHER_NS)))
    assert (refused.tool, refused.why) == (None, "namespace")
    assert matched.tool == "tool"


def test_a_hostile_script_under_a_genuine_path_is_refused_by_its_inode(machine):
    hostile = machine.base / "hostile.py"
    hostile.write_text("# hostile\n")
    # What a bind mount shows: the held path text says sanctioned, the file is another.
    machine.honest_chain(held=hostile)
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-script-unsanctioned"


def test_a_hostile_binary_under_the_launcher_path_is_refused_by_its_inode(machine):
    machine.honest_chain(launcher_exe=machine.copy(machine.launcher, "hostile-launch"))
    assert verdict_of(machine).why == "no-launcher"


# -------- L9: the interpreter below the launcher is the pinned one --------


def test_a_different_interpreter_below_the_launcher_is_refused(machine):
    hostile = machine.copy(machine.interpreter, "python3.99")
    machine.honest_chain(interpreter_exe=hostile)
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "interpreter"


def test_a_launcher_that_is_itself_the_peer_has_no_interpreter_below_it(machine):
    machine.honest_chain()
    assert verdict_of(machine, 30).why == "interpreter"


# -------- L9b: the launcher's only child is the process below it --------


def test_a_launcher_with_a_second_child_is_refused(machine):
    """A child that was forked before the launcher took over its parent's pid."""
    machine.honest_chain(launcher_children=(20, 99))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_a_launcher_whose_only_child_is_not_the_process_below_is_refused(machine):
    machine.honest_chain(launcher_children=(99,))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_a_launcher_whose_children_cannot_be_read_is_refused(machine):
    """A kernel built without CONFIG_PROC_CHILDREN has no such file: fail closed."""
    machine.honest_chain(launcher_children=None)
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "unreadable"


def test_the_children_of_every_task_are_read(machine):
    machine.honest_chain(launcher_children=(20,))
    other = machine.proc / "30" / "task" / "31"
    other.mkdir()
    (other / "children").write_text("99 ")
    assert verdict_of(machine).why == "launcher-disagreement"


def test_a_native_launch_with_a_second_child_is_refused(machine):
    machine.native_chain(launcher_children=(20, 99))
    assert verdict_of(machine).why == "launcher-disagreement"


def test_a_native_launch_with_only_the_tool_below_is_matched(machine):
    machine.native_chain()
    assert verdict_of(machine).tool == "native-tool"


# -------- L10: the matched launcher is read again --------


class ChangingInspector:
    """An inspector whose launcher changes after the first read of it."""

    def __init__(self, inner: plinux.LinuxInspector, replace: Any) -> None:
        self._inner, self._replace, self._reads = inner, replace, 0
        self.pin = inner.pin

    def walk_rules(self, sanctioned: Any, uid: int) -> Any:
        return self._inner.walk_rules(sanctioned, uid)

    def peer(self, conn: Any) -> Any:
        return self._inner.peer(conn)

    def release(self) -> None:
        self._inner.release()

    def info(self, pid: int) -> Optional[pbase.ProcInfo]:
        found = self._inner.info(pid)
        if pid == 30 and found is not None:
            self._reads += 1
            if self._reads > 1:
                return self._replace(found)
        return found


@pytest.mark.parametrize(
    "change",
    [
        lambda found: found.__class__(**{**found.__dict__, "started": (999, 0)}),
        lambda found: found.__class__(**{**found.__dict__, "exe_id": (1, 2)}),
        lambda found: found.__class__(
            **{**found.__dict__, "held": pbase.HeldFile((1, 2), found.held.path)}
        ),
    ],
    ids=["start-tuple", "exe-identity", "held-file"],
)
def test_a_launcher_that_changes_between_the_two_reads_is_refused(machine, change):
    machine.honest_chain()
    inspector = ChangingInspector(machine.inspector(), change)
    verdict = verdict_of(machine, inspector=inspector)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_an_unchanged_launcher_is_matched_after_two_reads(machine):
    machine.honest_chain()
    inspector = ChangingInspector(machine.inspector(), lambda found: found)
    assert verdict_of(machine, inspector=inspector).tool == "tool"


# -------- the other reasons --------


def test_a_refused_name_in_a_far_ancestor_does_not_hide_the_nearer_reason(machine):
    write_launch_proc(
        machine.proc,
        10,
        exe=machine.interpreter,
        argv=("python3", str(machine.script)),
        ppid=20,
    )
    write_launch_proc(
        machine.proc,
        20,
        exe=machine.copy(machine.native, "shell"),
        argv=("sh",),
        env=("LD_LIBRARY_PATH",),
    )
    assert verdict_of(machine).why == "interpreter-direct"


def test_an_injection_variable_in_the_launcher_is_refused_with_env(machine):
    machine.honest_chain(launcher_env=("LD_PRELOAD",))
    assert verdict_of(machine).why == "env"


@pytest.mark.parametrize("name", ["GCONV_PATH", "LOCPATH", "NLSPATH"])
def test_a_libc_module_variable_in_the_launcher_is_refused_with_env(machine, name):
    machine.honest_chain(launcher_env=(name,))
    assert verdict_of(machine).why == "env"


def test_a_process_with_no_namespace_links_is_unreadable(machine):
    machine.honest_chain()
    write_launch_proc(
        machine.proc, 11, exe=machine.interpreter, argv=("python3",), ns=None
    )
    assert verdict_of(machine, 11).why == "unreadable"


def test_a_chain_longer_than_the_depth_is_refused_with_depth(machine):
    for i in range(7):
        write_launch_proc(
            machine.proc,
            10 + i,
            exe=machine.interpreter,
            argv=("python3", "-I", "/x/hop"),
            ppid=11 + i,
        )
    write_launch_proc(
        machine.proc,
        17,
        exe=machine.launcher,
        argv=(str(machine.launcher), str(machine.script)),
        held=machine.script,
    )
    assert verdict_of(machine).why == "depth"


def test_the_known_chains_are_inside_the_depth(machine):
    """A client under a tool under a second tool's launcher: two interpreters, one launcher."""
    write_launch_proc(
        machine.proc, 10, exe=machine.interpreter, argv=("python3",), ppid=20
    )
    write_launch_proc(
        machine.proc, 20, exe=machine.interpreter, argv=("python3",), ppid=30
    )
    write_launch_proc(
        machine.proc,
        30,
        exe=machine.launcher,
        argv=(str(machine.launcher), str(machine.script)),
        held=machine.script,
        children=(20,),
    )
    assert verdict_of(machine).tool == "tool"


# -------- native executables --------


def test_a_native_sanctioned_executable_run_directly_is_refused(machine):
    """Its environment would be read from its own writable memory, so it never counts alone."""
    write_launch_proc(machine.proc, 10, exe=machine.native, argv=("native-tool",))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "native-direct"


def test_a_client_under_a_directly_run_native_executable_is_refused(machine):
    write_launch_proc(
        machine.proc, 10, exe=machine.interpreter, argv=("python3",), ppid=20
    )
    write_launch_proc(
        machine.proc, 20, exe=machine.native, argv=("native-tool",), ppid=1
    )
    assert verdict_of(machine).why == "native-direct"


def test_a_native_executable_started_through_the_launcher_is_matched(machine):
    machine.native_chain()
    verdict = verdict_of(machine, 20)
    assert verdict.tool == "native-tool" and verdict.why is None


def test_a_client_under_a_native_tool_under_the_launcher_is_matched(machine):
    machine.native_chain()
    assert verdict_of(machine, 10).tool == "native-tool"


def test_a_copy_of_a_native_executable_under_the_launcher_is_refused(machine):
    copy = machine.copy(machine.native, "native-tool-copy")
    machine.native_chain(tool_exe=copy)
    verdict = verdict_of(machine, 20)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_the_interpreter_below_a_launcher_that_holds_a_native_file_is_refused(machine):
    machine.native_chain(tool_exe=machine.interpreter)
    verdict = verdict_of(machine, 20)
    assert verdict.tool is None and verdict.why == "launcher-disagreement"


def test_a_launcher_that_is_itself_the_peer_holding_a_native_file_is_refused(machine):
    machine.native_chain()
    assert verdict_of(machine, 30).why == "launcher-disagreement"


def test_a_launcher_run_on_a_native_file_that_is_not_sanctioned_is_refused(machine):
    other = machine.base / "bin" / "other-native"
    other.write_bytes(b"\x7fELF another native stand-in\n")
    other.chmod(0o755)
    machine.native_chain(
        tool_exe=other, held=other, launcher_argv=(str(machine.launcher), str(other))
    )
    verdict = verdict_of(machine, 20)
    assert verdict.tool is None and verdict.why == "launcher-script-unsanctioned"


def test_a_copy_of_a_native_executable_is_not_matched(machine):
    copy = machine.copy(machine.native, "native-tool-copy")
    write_launch_proc(machine.proc, 10, exe=copy, argv=("native-tool",))
    verdict = verdict_of(machine)
    assert verdict.tool is None and verdict.why == "no-launcher"


def test_a_native_executable_in_another_namespace_is_refused(machine):
    write_launch_proc(
        machine.proc, 10, exe=machine.native, argv=("native-tool",), ns=OTHER_NS
    )
    assert verdict_of(machine).why == "namespace"


# -------- no launcher, no service (L15) --------


def test_an_inspector_with_no_launcher_pin_matches_nothing(machine):
    machine.honest_chain()
    bare = plinux.LinuxInspector(
        proc_root=str(machine.proc), pidfd_alive=lambda fd: True
    )
    verdict = verdict_of(machine, inspector=bare)
    assert verdict.tool is None and verdict.why == "no-launcher"


def test_a_pure_wheel_on_linux_serves_nobody_and_names_the_wheel(short_dir):
    inspector = kpeer.make_inspector(
        "linux",
        frozenset({"darwin", "linux"}),
        launcher_folder=str(short_dir / "none"),
        peerpidfd=True,
    )
    assert isinstance(inspector, pnone.NoInspector)
    assert "platform wheel" in inspector.reason
    assert kpeer.start_notes(inspector) == [f"serving nobody: {inspector.reason}"]


def test_the_reason_tokens_are_a_closed_list_with_no_path_or_value(machine):
    machine.honest_chain(client_ns=OTHER_NS)
    verdict = verdict_of(machine)
    assert verdict.why in plaunch.REASONS


# -------- macOS and the shared rules are unchanged --------


def test_an_inspector_with_no_launcher_rules_still_matches_an_interpreter_script(
    short_dir,
):
    """The macOS rule set: an interpreter's script argument still names the tool."""
    tool = write_tool(short_dir)
    table = {
        10: pbase.ProcInfo(
            pid=10,
            ppid=1,
            uid=os.getuid(),
            started=(1, 1),
            exec_path="/opt/p/python3",
            argv=("/opt/p/python3", "-I", str(tool)),
            env_names=frozenset(),
        )
    }
    verifier = pbase.PeerVerifier(
        FakeInspector((os.getuid(), 10), table), {"example": str(tool)}, os.getuid()
    )
    verdict = verifier.verify(None)  # type: ignore[arg-type]
    assert verdict.tool == "example" and verdict.why is None


def test_a_macos_refusal_carries_a_reason_from_the_closed_list(short_dir):
    tool = write_tool(short_dir)
    table = {
        10: pbase.ProcInfo(
            pid=10,
            ppid=1,
            uid=os.getuid(),
            started=(1, 1),
            exec_path="/opt/p/python3",
            argv=("python3", "-c", "pass"),
            env_names=frozenset(),
        )
    }
    verifier = pbase.PeerVerifier(
        FakeInspector((os.getuid(), 10), table), {"example": str(tool)}, os.getuid()
    )
    verdict = verifier.verify(None)  # type: ignore[arg-type]
    assert verdict.tool is None and verdict.why == "interpreter-flag"


# -------- the audit line --------


def served(machine: Machine, short_dir: Path) -> Any:
    return Rig(
        short_dir,
        machine.verifier(),
        scopes={name: tuple(FIVE) for name in machine.sanctioned},
        name="audit",
    )


def test_a_linux_peer_refusal_audits_its_reason_and_nothing_else(machine, short_dir):
    machine.honest_chain(client_ns=OTHER_NS)
    rig = served(machine, short_dir)
    try:
        rig.lines.clear()
        verdict = rig.server._verifier.verify(Conn(10))
        assert verdict.why == "namespace"
        service, code, pid, tool, value, field = rig.server._decide(
            _ReplyConn(10), b'{"v": 1, "service": "ALPHA_API_KEY"}'
        )
        assert (code, field) == ("peer-refused", "why=namespace")
        rig.server._audit(service, pid, tool, code, field)
        line = rig.lines[-1]
        assert line.endswith("result=peer-refused why=namespace session=-")
        assert str(machine.base) not in line
    finally:
        rig.server.stop()


class _ReplyConn(Conn):
    """A connection that carries one valid request, then answers peer credentials."""

    def __init__(self, pid: int) -> None:
        super().__init__(pid)
        self._sent = False

    def settimeout(self, seconds: Any) -> None:
        pass

    def recv(self, size: int) -> bytes:
        if self._sent:
            return b""
        self._sent = True
        return b'{"v": 1, "service": "ALPHA_API_KEY"}\n'


def test_a_macos_refusal_audit_field_names_its_reason(short_dir):
    tool = write_tool(short_dir)
    table = {
        10: pbase.ProcInfo(
            pid=10,
            ppid=1,
            uid=os.getuid(),
            started=(1, 1),
            exec_path="/opt/p/python3",
            argv=("python3", "-c", "pass"),
            env_names=frozenset(),
        )
    }
    verifier = pbase.PeerVerifier(
        FakeInspector((os.getuid(), 10), table), {"example": str(tool)}, os.getuid()
    )
    rig = Rig(
        short_dir,
        verifier,
        scopes={"example": tuple(FIVE)},
        name="audit-mac",
    )
    try:
        _, code, _, _, _, field = rig.server._decide(
            _ReplyConn(10), b'{"v": 1, "service": "ALPHA_API_KEY"}'
        )
        assert (code, field) == ("peer-refused", "why=interpreter-flag")
    finally:
        rig.server.stop()
