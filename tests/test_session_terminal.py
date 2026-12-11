"""Terminal checks for `start` and the daemon: who has a terminal, and who may pass.

Residual risk noted: these tests drive only the seam defaults (isatty, open_tty)
and stand-in readers; the real kernel reads (/dev/tty, libproc, /proc) are
exercised by the live-check modules, not here, so a kernel that lies about
tty ownership is outside what this file can catch.
"""

import builtins
import os
import sys

import pytest

REAL_SESSION_CHECKS = True

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="session checks are POSIX only"
)


def session():
    import keysteward.session as mod

    return mod


def refusal(why):
    mod = session()
    return pytest.raises(mod.SessionRefusal)


def tty_ok(fd=0):
    return True


def tty_dead(fd=0):
    return False


def open_tty_ok():
    return object()


def open_tty_dead():
    raise OSError("no controlling terminal")


def facts(mod, path="/bin/sh", ppid=1, uid=0, tty=0):
    return mod.ProcFacts(path=path, ppid=ppid, uid=uid, tty=tty)


# ------------------------------- check_terminal -------------------------------


def test_check_terminal_passes_with_a_terminal_and_a_controlling_tty():
    session().check_terminal(isatty=tty_ok, open_tty=open_tty_ok)


@pytest.mark.parametrize(
    "isatty, open_tty",
    [(tty_dead, open_tty_ok), (tty_ok, open_tty_dead), (tty_dead, open_tty_dead)],
)
def test_without_stdin_tty_or_a_controlling_tty_it_refuses_no_terminal(
    isatty, open_tty
):
    with refusal("no-terminal") as info:
        session().check_terminal(isatty=isatty, open_tty=open_tty)
    assert info.value.why == "no-terminal"
    assert str(info.value) == "why=no-terminal"


@pytest.mark.parametrize("name", ("KEYSTEWARD_ASSUME_TERMINAL", "CI"))
def test_an_environment_variable_does_not_turn_a_pipe_into_a_terminal(
    monkeypatch, name
):
    monkeypatch.setenv(name, "1")
    with refusal("no-terminal") as info:
        session().check_terminal(isatty=tty_dead, open_tty=open_tty_ok)
    assert info.value.why == "no-terminal"


def test_the_defaults_come_from_os_isatty_and_opening_dev_tty(monkeypatch):
    """The real defaults are used: os.isatty on fd 0 and open('/dev/tty')."""
    monkeypatch.setattr(os, "isatty", tty_dead)
    with refusal("no-terminal") as info:
        session().check_terminal()
    assert info.value.why == "no-terminal"


# --------------------------- check_daemon_terminal ----------------------------


def test_a_daemon_with_its_own_terminal_passes_even_with_an_unreadable_parent():
    def reader(pid):
        return None

    session().check_daemon_terminal(
        reader=reader, isatty=tty_ok, open_tty=open_tty_ok, parent_pid=7
    )


def test_a_daemon_passes_on_its_launchers_terminal():
    def reader(pid):
        assert pid == 4021
        return facts(session(), tty=4021)

    session().check_daemon_terminal(
        reader=reader, isatty=tty_dead, open_tty=open_tty_dead, parent_pid=4021
    )


def test_a_daemon_without_any_terminal_refuses_no_terminal():
    def reader(pid):
        return facts(session(), tty=0)

    with refusal("no-terminal") as info:
        session().check_daemon_terminal(
            reader=reader, isatty=tty_dead, open_tty=open_tty_dead, parent_pid=4021
        )
    assert info.value.why == "no-terminal"


def test_a_reparented_daemon_is_no_terminal_even_when_the_reader_shows_a_tty():
    """R4: pid 1 as launcher means the launcher is gone; its tty line is stale."""

    def reader(pid):
        assert pid == 1
        return facts(session(), tty=518)

    with refusal("no-terminal") as info:
        session().check_daemon_terminal(
            reader=reader, isatty=tty_dead, open_tty=open_tty_dead, parent_pid=1
        )
    assert info.value.why == "no-terminal"


def test_a_reparented_daemon_with_no_reader_answer_is_no_terminal():
    def reader(pid):
        return None

    with refusal("no-terminal") as info:
        session().check_daemon_terminal(
            reader=reader, isatty=tty_dead, open_tty=open_tty_dead, parent_pid=1
        )
    assert info.value.why == "no-terminal"


# -------------------------------- verify_start --------------------------------


def test_verify_start_reports_the_agent_ancestor_before_the_missing_terminal(
    monkeypatch,
):
    """The ancestry check runs first: both faults present, agent-ancestor wins."""
    mod = session()

    def read_process(pid):
        return facts(mod, path="/opt/tools/claude/versions/9", ppid=1, uid=os.getuid())

    monkeypatch.setattr(mod, "read_process", read_process)
    monkeypatch.setattr(os, "isatty", tty_dead)
    monkeypatch.setattr(builtins, "open", open_tty_dead)
    with refusal("agent-ancestor") as info:
        mod.verify_start()
    assert info.value.why == "agent-ancestor"


def test_verify_start_passes_a_clean_tree_with_a_terminal(monkeypatch):
    mod = session()

    def read_process(pid):
        return facts(mod, path="/usr/bin/login", ppid=1, uid=os.getuid())

    monkeypatch.setattr(mod, "read_process", read_process)
    monkeypatch.setattr(os, "isatty", tty_ok)
    monkeypatch.setattr(builtins, "open", lambda *a, **k: object())
    mod.verify_start()


# -------------------------------- verify_daemon -------------------------------


def test_verify_daemon_passes_when_the_launcher_holds_a_terminal(monkeypatch):
    mod = session()

    def read_process(pid):
        return facts(mod, path="/usr/bin/login", ppid=1, uid=os.getuid(), tty=4021)

    monkeypatch.setattr(mod, "read_process", read_process)
    monkeypatch.setattr(os, "isatty", tty_dead)
    monkeypatch.setattr(builtins, "open", open_tty_dead)
    mod.verify_daemon(parent_pid=4021)


def test_verify_daemon_refuses_no_terminal_when_no_one_holds_a_terminal(
    monkeypatch,
):
    mod = session()

    def read_process(pid):
        return facts(mod, path="/usr/bin/login", ppid=1, uid=os.getuid(), tty=0)

    monkeypatch.setattr(mod, "read_process", read_process)
    monkeypatch.setattr(os, "isatty", tty_dead)
    monkeypatch.setattr(builtins, "open", open_tty_dead)
    with refusal("no-terminal") as info:
        mod.verify_daemon(parent_pid=4021)
    assert info.value.why == "no-terminal"
