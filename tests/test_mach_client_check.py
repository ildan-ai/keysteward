"""The macOS client checks who answered: the audit token of the answer message
must name the process the pid file recorded, read through the stand-in kernel
(tests/darwin_fakes.py) on any host."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
from typing import Dict, Tuple

import pytest

from darwin_fakes import FakeConn, FakeKernel, make_inspector
from keysteward import cli, config

mac_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")

BROKER = 500
PYTHON_PATH = "/usr/local/bin/python3"
DAEMON_ARGV = (PYTHON_PATH, "-I", "-m", "keysteward.daemon")


def world(monkeypatch) -> Tuple[FakeKernel, object, Dict[str, str]]:
    kernel = FakeKernel()
    kernel.add(BROKER, PYTHON_PATH, ppid=1, argv=DAEMON_ARGV)
    inspector = make_inspector(kernel, monkeypatch)
    record = {"pid": str(BROKER), "started": "x", "command": "x", "exe": PYTHON_PATH}
    return kernel, inspector, record


def words_for(pid: int, version: int = 1) -> Tuple[int, ...]:
    return struct.unpack("=8I", FakeConn(pid, version=version).token)


DEFAULT = object()


def accepted(
    monkeypatch, words: Tuple[int, ...], record: Dict[str, str] = DEFAULT
) -> str:
    from keysteward import client_mach

    _kernel, inspector, default = world(monkeypatch)
    return client_mach.verify_broker(
        words, default if record is DEFAULT else record, inspector, os.getuid()
    )


def test_the_recorded_broker_is_accepted(monkeypatch):
    assert accepted(monkeypatch, words_for(BROKER)) is None


def test_a_missing_or_shapeless_record_is_refused_as_no_record(monkeypatch):
    words = words_for(BROKER)
    assert accepted(monkeypatch, words, None) == "no-record"
    assert (
        accepted(monkeypatch, words, {"pid": str(BROKER), "started": "x"})
        == "no-record"
    )
    assert (
        accepted(
            monkeypatch,
            words,
            {"pid": "5x0", "started": "x", "command": "x", "exe": PYTHON_PATH},
        )
        == "no-record"
    )


def test_another_users_token_is_refused_as_user(monkeypatch):
    words = list(words_for(BROKER))
    words[1] = os.getuid() + 1
    assert accepted(monkeypatch, tuple(words)) == "user"
    words = list(words_for(BROKER))
    words[3] = os.getuid() + 1
    assert accepted(monkeypatch, tuple(words)) == "user"


def test_another_pids_token_is_refused_as_pid(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    kernel.add(501, PYTHON_PATH, ppid=1, argv=DAEMON_ARGV)
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(501), record, inspector, os.getuid())
        == "pid"
    )


def test_a_record_for_another_program_is_refused_as_program(monkeypatch):
    words = words_for(BROKER)
    record = {"pid": str(BROKER), "started": "x", "command": "x", "exe": "/other"}
    assert accepted(monkeypatch, words, record) == "program"


def test_a_pid_running_another_program_is_refused_as_command(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    kernel.add(BROKER, PYTHON_PATH, ppid=1, argv=(PYTHON_PATH, "-c", "pass"))
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        == "command"
    )


def test_a_pid_whose_flag_like_word_carries_code_is_refused_as_command(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    kernel.add(
        BROKER,
        PYTHON_PATH,
        ppid=1,
        argv=(
            PYTHON_PATH,
            "-I",
            "-c",
            "-exec(open('x').read())",
            "-m",
            "keysteward.daemon",
        ),
    )
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        == "command"
    )


def test_a_daemon_given_extra_words_is_refused_as_command(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    kernel.add(BROKER, PYTHON_PATH, ppid=1, argv=DAEMON_ARGV + ("--config", "x"))
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        == "command"
    )


def test_a_token_for_a_gone_version_is_refused_as_path(monkeypatch):
    assert accepted(monkeypatch, words_for(BROKER, version=2)) == "path"


def test_a_path_changing_between_the_token_reads_is_refused_as_changed(monkeypatch):
    kernel, inspector, record = world(monkeypatch)

    def move_broker():
        kernel.procs[BROKER].path = PYTHON_PATH + "-elsewhere"

    kernel.hooks[("pidpath_token", BROKER, 1)] = move_broker
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        == "changed"
    )


def test_the_reads_run_path_then_argv_then_path_again(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        is None
    )
    token = [
        i for i, c in enumerate(kernel.calls) if c[:2] == ("pidpath_token", BROKER)
    ]
    argv = [i for i, c in enumerate(kernel.calls) if c == ("sysctl", BROKER)]
    assert token and argv
    assert token[0] < argv[0] and token[-1] > argv[-1]


def test_a_forged_record_alone_is_not_enough(monkeypatch):
    kernel, inspector, record = world(monkeypatch)
    # The recorded pid and exe, but the command line of an unrelated program.
    kernel.add(BROKER, PYTHON_PATH, ppid=1, argv=("/bin/sleep", "100"))
    from keysteward import client_mach

    assert (
        client_mach.verify_broker(words_for(BROKER), record, inspector, os.getuid())
        == "command"
    )


@mac_only
def test_session_name_names_the_manager():
    from keysteward.client_mach import session_name

    assert session_name()


def test_session_name_falls_back_to_unknown(monkeypatch):
    from keysteward.client_mach import session_name

    def broken(*args, **kwargs):
        raise OSError("no launcher")

    monkeypatch.setattr(subprocess, "run", broken)
    assert session_name() == "unknown"


def test_broker_record_reads_what_start_wrote(monkeypatch, tmp_path):
    from keysteward.client_mach import broker_record

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert broker_record() is None
    path = os.path.join(config.state_dir(), "pid")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cli.write_pidfile(path, os.getpid(), exe="/x")
    record = broker_record()
    assert record is not None
    assert record["exe"] == "/x"
    assert record["pid"].isdigit()
