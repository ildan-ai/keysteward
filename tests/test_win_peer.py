"""The Windows peer check: impersonation that always reverts, and no ancestor counts."""

import pytest

from keysteward.errors import BrokerError
from keysteward.peer import windows as pw
from keysteward.winapi import SID_SYSTEM, ProcessFacts, TokenFacts
from winfakes import (
    EVERYONE_SID,
    OTHER_SID,
    USER_SID,
    FakePipeConnection,
    FakeWin32,
)

TOOL = r"C:\Tools\tool.exe"
INTERP = r"C:\Python\python.exe"
ENTRY = r"C:\Python\Scripts\keysteward.exe"


def facts(
    pid=10,
    ppid=1,
    image=TOOL,
    command=None,
    env=(),
    created=500,
) -> ProcessFacts:
    return ProcessFacts(
        pid=pid,
        ppid=ppid,
        created=created,
        image_path=image,
        command_line=command if command is not None else f'"{image}"',
        env_names=frozenset(name.upper() for name in env),
    )


class Rig:
    def __init__(self, sanctioned=None, agent_markers=()) -> None:
        self.win = FakeWin32()
        self.conn = FakePipeConnection(pid=10)
        self.win.bound = self.conn
        self.win.processes[10] = facts()
        self.verifier = pw.WindowsPeerVerifier(
            self.win,
            USER_SID,
            sanctioned if sanctioned is not None else {"example": TOOL},
            (ENTRY,),
            agent_markers,
        )

    def tool(self, process: ProcessFacts) -> pw.WindowsVerdict:
        self.win.processes[10] = process
        return self.verifier.verify(self.conn, pw.TOOL)


def test_a_sanctioned_program_run_directly_is_accepted():
    verdict = Rig().tool(facts())
    assert (verdict.allowed, verdict.tool, verdict.pid) == (True, "example", 10)


def test_every_check_runs_while_impersonating_and_reverts_once():
    rig = Rig()
    rig.tool(facts())
    assert rig.conn.impersonations == 1 and rig.conn.reverts == 1
    assert not rig.conn.impersonating


def test_the_pid_is_read_twice_with_its_creation_time():
    rig = Rig()
    rig.tool(facts())
    assert rig.win.read_pids == [10, 10]


def test_a_process_swapped_between_the_two_reads_is_refused():
    rig = Rig()
    rig.win.second_reads[10] = facts(created=999)
    verdict = rig.tool(facts())
    assert (verdict.allowed, verdict.reason) == (
        False,
        "the process changed during the check",
    )


def test_a_different_image_between_the_reads_is_refused():
    rig = Rig()
    rig.win.second_reads[10] = facts(image=r"C:\Other\x.exe")
    assert rig.tool(facts()).reason == "the process changed during the check"


# ------------------------------- the ancestor rule --------------------------


def test_a_sanctioned_parent_does_not_admit_its_child():
    """Red against an ancestor walk: the child here names a sanctioned parent."""
    rig = Rig()
    rig.win.processes[20] = facts(pid=20, ppid=1, image=TOOL)
    verdict = rig.tool(facts(pid=10, ppid=20, image=r"C:\Users\u\agent.exe"))
    assert verdict.allowed is False
    assert verdict.reason == "not a sanctioned program"
    # The parent is never opened, so it cannot be used to admit anything.
    assert 20 not in rig.win.read_pids


def test_the_parent_pid_is_read_for_the_audit_line_only():
    verdict = Rig().tool(facts(ppid=4321))
    assert verdict.ppid == 4321


def test_a_program_not_on_the_list_is_refused():
    verdict = Rig().tool(facts(image=r"C:\Tools\other.exe"))
    assert (verdict.allowed, verdict.reason) == (False, "not a sanctioned program")


# ------------------------------ interpreters --------------------------------


def script(path=TOOL, *flags, image=INTERP) -> ProcessFacts:
    quoted = " ".join([f'"{image}"', *flags, f'"{path}"'])
    return facts(image=image, command=quoted)


def test_a_sanctioned_script_under_an_interpreter_is_accepted():
    assert Rig().tool(script()).tool == "example"


@pytest.mark.parametrize("flag", ["-u", "-B", "-E", "-s", "-S", "-I"])
def test_a_harmless_interpreter_flag_is_accepted(flag):
    assert Rig().tool(script(TOOL, flag)).allowed


@pytest.mark.parametrize("image", [r"C:\Perl\perl.exe", r"C:\Ruby\ruby.exe"])
@pytest.mark.parametrize("flag", ["-I", "-E", "-s"])
def test_a_python_flag_is_refused_for_perl_and_ruby(image, flag):
    assert not Rig().tool(script(TOOL, flag, image=image)).allowed


@pytest.mark.parametrize("flag", ["-c", "-m", "-X", "-W"])
def test_an_interpreter_flag_that_runs_other_code_is_refused(flag):
    verdict = Rig().tool(script(TOOL, flag))
    assert (verdict.allowed, verdict.reason) == (
        False,
        "the program is not one that can be named",
    )


def test_a_relative_script_path_is_refused():
    assert not Rig().tool(script("tool.py")).allowed


def test_an_interpreter_with_no_script_is_refused():
    assert not Rig().tool(facts(image=INTERP, command=f'"{INTERP}"')).allowed


@pytest.mark.parametrize(
    "image", [INTERP, INTERP.replace("python", "pythonw"), r"C:\n\NODE.EXE"]
)
def test_an_interpreter_is_recognised_without_its_extension_and_in_any_case(image):
    assert Rig().tool(script(TOOL, image=image)).allowed


@pytest.mark.parametrize(
    "variable",
    [
        "PYTHONPATH",
        "pythonstartup",
        "PYTHONPYCACHEPREFIX",
        "pythonpycacheprefix",
        "PYTHONIOENCODING",
        "NODE_OPTIONS",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "COR_PROFILER",
        "CORECLR_ENABLE_PROFILING",
    ],
)
def test_an_injection_variable_in_the_peer_is_refused(variable):
    verdict = Rig().tool(facts(env=(variable,)))
    assert (verdict.allowed, verdict.reason) == (
        False,
        "the program is not one that can be named",
    )


@pytest.mark.parametrize("variable", ["PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"])
def test_a_python_variable_that_cannot_change_what_runs_is_not_refused(variable):
    assert Rig().tool(facts(env=(variable,))).allowed


def test_the_unix_loader_variables_are_not_on_the_windows_list():
    assert not any(
        name.startswith(("LD_", "DYLD_")) for name in pw.WINDOWS_INJECTION_ENV
    )
    assert Rig().tool(facts(env=("LD_PRELOAD",))).allowed


# ---------------------------- token and integrity ---------------------------


@pytest.mark.parametrize("sid", [OTHER_SID, SID_SYSTEM, EVERYONE_SID, ""])
def test_a_token_for_another_account_is_refused(sid):
    rig = Rig()
    rig.win.token = TokenFacts(sid, False, 0x2000)
    verdict = rig.tool(facts())
    assert (verdict.allowed, verdict.reason) == (False, "not the configured account")
    assert rig.win.read_pids == []


def test_an_elevated_token_is_refused():
    rig = Rig()
    rig.win.token = TokenFacts(USER_SID, True, 0x2000)
    assert rig.tool(facts()).reason == "an elevated token"


@pytest.mark.parametrize("rid", [0x3000, 0x4000, 0x5000])
def test_a_token_above_medium_integrity_is_refused(rid):
    rig = Rig()
    rig.win.token = TokenFacts(USER_SID, False, rid)
    assert rig.tool(facts()).reason == "above medium integrity"


@pytest.mark.parametrize("rid", [0x0000, 0x1000, 0x2000])
def test_medium_and_lower_integrity_is_accepted(rid):
    rig = Rig()
    rig.win.token = TokenFacts(USER_SID, False, rid)
    assert rig.tool(facts()).allowed


def test_the_same_program_un_elevated_is_accepted_after_an_elevated_one_is_not():
    rig = Rig()
    rig.win.token = TokenFacts(USER_SID, True, 0x3000)
    assert not rig.tool(facts()).allowed
    rig.win.token = TokenFacts(USER_SID, False, 0x2000)
    assert rig.tool(facts()).allowed


# ----------------------------- impersonation --------------------------------


def test_a_client_that_cannot_be_impersonated_is_refused_and_nothing_is_read():
    rig = Rig()
    rig.conn.impersonate_error = OSError(1368, "identification level")
    verdict = rig.tool(facts())
    assert (verdict.allowed, verdict.reason) == (
        False,
        "the client cannot be impersonated",
    )
    assert rig.win.read_pids == []
    assert rig.conn.reverts == 0


@pytest.mark.parametrize(
    "fault",
    [RuntimeError("boom"), OSError(5, "denied"), KeyError("x"), ValueError("v")],
)
def test_revert_runs_on_every_exit_path_including_a_fault_between_the_calls(fault):
    """A fault injected between ImpersonateNamedPipeClient and RevertToSelf."""
    rig = Rig()
    rig.win.read_fault = fault
    try:
        rig.verifier.verify(rig.conn, pw.TOOL)
    except Exception:
        pass
    assert rig.conn.impersonations == 1
    assert rig.conn.reverts == 1
    assert not rig.conn.impersonating


def test_revert_runs_when_the_token_read_fails():
    rig = Rig()
    rig.win.token_error = OSError(5, "denied")
    assert rig.verifier.verify(rig.conn, pw.TOOL).allowed is False
    assert rig.conn.reverts == 1


def test_a_failed_read_is_a_refusal_and_the_next_request_is_served():
    rig = Rig()
    rig.win.process_errors[10] = OSError(5, "denied")
    assert (
        rig.verifier.verify(rig.conn, pw.TOOL).reason == "the process could not be read"
    )
    del rig.win.process_errors[10]
    assert rig.verifier.verify(rig.conn, pw.TOOL).allowed


def test_a_revert_that_fails_is_fatal_for_the_thread():
    rig = Rig()

    def broken() -> None:
        raise OSError("cannot revert")

    rig.conn.revert = broken  # type: ignore[method-assign]
    with pytest.raises(BrokerError, match="cannot revert"):
        rig.verifier.verify(rig.conn, pw.TOOL)


# ------------------------------- trusted path -------------------------------


def test_a_sanctioned_program_that_others_can_write_is_refused():
    rig = Rig()
    rig.win.writers[TOOL] = frozenset({SID_SYSTEM, EVERYONE_SID})
    assert not rig.tool(facts()).allowed


def test_a_sanctioned_program_the_allowed_user_owns_is_accepted():
    rig = Rig()
    rig.win.writers[TOOL] = frozenset({SID_SYSTEM, USER_SID})
    assert rig.tool(facts()).allowed


def test_a_sanctioned_program_another_user_can_write_is_refused():
    rig = Rig()
    rig.win.writers[r"C:\Tools"] = frozenset({OTHER_SID})
    assert not rig.tool(facts()).allowed


def test_the_path_match_ignores_case():
    rig = Rig(sanctioned={"example": r"C:\TOOLS\Tool.EXE"})
    assert rig.tool(facts(image=r"c:\tools\tool.exe")).allowed


def test_a_link_to_a_sanctioned_program_is_resolved_before_the_match():
    rig = Rig()
    rig.win.links[r"C:\Users\u\link.exe"] = TOOL
    assert rig.tool(facts(image=r"C:\Users\u\link.exe")).tool == "example"


# ------------------------- the entry and the user modes ---------------------


def entry_verdict(rig: Rig, **kwargs) -> pw.WindowsVerdict:
    rig.win.processes[10] = facts(
        image=INTERP, command=f'"{INTERP}" "{ENTRY}" start', **kwargs
    )
    return rig.verifier.verify(rig.conn, pw.ENTRY)


def test_the_installed_entry_is_accepted_for_load_and_stop():
    verdict = entry_verdict(Rig())
    assert (verdict.allowed, verdict.tool) == (True, pw.ENTRY)


def test_a_sanctioned_tool_is_not_the_entry():
    rig = Rig()
    rig.win.processes[10] = facts()
    assert rig.verifier.verify(rig.conn, pw.ENTRY).reason == "not the installed entry"


def test_the_entry_with_an_agent_marker_is_refused_and_says_so():
    verdict = entry_verdict(Rig(), env=("claudecode",))
    assert (verdict.allowed, verdict.agent_session, verdict.reason) == (
        False,
        True,
        "an agent session",
    )


def test_a_configured_agent_marker_counts():
    verdict = entry_verdict(Rig(agent_markers=("MY_AGENT",)), env=("my_agent",))
    assert verdict.agent_session and not verdict.allowed


def test_a_module_run_of_the_entry_is_refused():
    rig = Rig()
    rig.win.processes[10] = facts(
        image=INTERP, command=f'"{INTERP}" -m keysteward start'
    )
    assert not rig.verifier.verify(rig.conn, pw.ENTRY).allowed


def test_the_user_mode_needs_only_the_token_and_a_readable_process():
    rig = Rig()
    rig.win.processes[10] = facts(image=r"C:\Anything\x.exe")
    assert rig.verifier.verify(rig.conn, pw.USER).allowed
    rig.win.token = TokenFacts(OTHER_SID, False, 0x2000)
    assert not rig.verifier.verify(rig.conn, pw.USER).allowed


def test_an_unmeasured_platform_refuses_every_mode_and_says_why():
    refuse = pw.RefuseAll("Windows serves nobody until it has been measured")
    conn = FakePipeConnection(pid=3)
    for mode in (pw.TOOL, pw.ENTRY, pw.USER):
        verdict = refuse.verify(conn, mode)
        assert (verdict.allowed, verdict.reason) == (
            False,
            "Windows serves nobody until it has been measured",
        )
    assert conn.impersonations == 0
