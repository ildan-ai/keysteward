"""The stand-in backend serves throwaway values and never reads the real one."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from keysteward import config as cfg
from keysteward import daemon
from keysteward.backends import standin
from keysteward.table import KeyTable
from test_broker import (
    GOOD_OP,
    SENTINEL,
    fake_op,
    needs_a_served_platform,
    start_env,
    write_config,
)


@pytest.fixture(autouse=True)
def plain_terminal(monkeypatch):
    for name in (
        "CLAUDECODE",
        "OPENCODE",
        "KEYSTEWARD_STAND_IN_VALUE",
        "KEY_BROKER_STAND_IN_VALUE",
    ):
        monkeypatch.delenv(name, raising=False)


def run_daemon(short_dir: Path, env: dict) -> "subprocess.Popen[bytes]":
    config = write_config(short_dir)
    proc = subprocess.Popen(
        [sys.executable, "-I", "-m", "keysteward.daemon", "--config", str(config)],
        env=env,
        stderr=subprocess.PIPE,
    )
    state = Path(env["KEY_BROKER_STATUS"])
    deadline = time.monotonic() + 20
    while not state.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert state.exists(), "the broker did not start"
    return proc


@needs_a_served_platform
def test_with_it_on_nothing_spawns_the_backend_program(short_dir):
    spy = short_dir / "bin"
    spy.mkdir()
    called = short_dir / "op-called"
    tool = spy / "op"
    tool.write_text(f"#!/bin/sh\necho ran >> {called}\nexit 1\n")
    tool.chmod(0o755)
    env = start_env(short_dir, PATH=f"{spy}{os.pathsep}{os.environ['PATH']}")
    proc = run_daemon(short_dir, env)
    try:
        assert not called.exists()
    finally:
        proc.terminate()
        err = proc.communicate(timeout=20)[1]
    assert b"STAND-IN" in err
    assert SENTINEL.encode() not in err


@needs_a_served_platform
def test_with_it_off_no_stand_in_value_is_ever_loaded(short_dir, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the stand-in loader ran with the selector unset")

    op = fake_op(short_dir, GOOD_OP)
    served = KeyTable()
    monkeypatch.setattr(daemon, "load_stand_in", refuse)
    monkeypatch.setattr(daemon, "harden", lambda: None)
    monkeypatch.setattr(daemon, "refuse_weak_ptrace_scope", lambda *a: None)
    monkeypatch.setattr(daemon, "KeyTable", lambda: served)
    monkeypatch.setattr(daemon, "make_op_checker", lambda path: StandInOp(op))
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEY_BROKER_STATUS", str(short_dir / "state" / "status"))
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"darwin", "linux"}))
    config = write_config(short_dir, max_hours=0.0001)
    assert daemon.main(["--config", str(config)]) == 0
    assert StandInOp.runs == 1


class StandInOp:
    """Runs the fake op program the way a real runner would."""

    runs = 0

    def __init__(self, op: Path):
        self.op = op

    def run(self, args, stdin, timeout):
        from keysteward.runners.base import OpResult

        StandInOp.runs += 1
        done = subprocess.run(
            [str(self.op), *args], input=stdin, capture_output=True, timeout=timeout
        )
        return OpResult(done.returncode, done.stdout, done.stderr)


def test_a_set_but_empty_selector_is_a_failure_not_a_real_read():
    with pytest.raises(Exception, match="stand-in value"):
        standin.load_stand_in(KeyTable(), ("EXAMPLE_API_KEY",), "")


NEW_NAME = "KEYSTEWARD_STAND_IN_VALUE"
OLD_NAME = "KEY_BROKER_STAND_IN_VALUE"


@pytest.mark.parametrize(
    "environ, wanted",
    [
        ({}, None),
        ({NEW_NAME: "new"}, "new"),
        ({OLD_NAME: "old"}, "old"),
        ({NEW_NAME: "new", OLD_NAME: "old"}, "new"),
        ({NEW_NAME: "", OLD_NAME: "old"}, ""),
        ({OLD_NAME: ""}, ""),
        ({NEW_NAME: "new", OLD_NAME: ""}, "new"),
    ],
    ids=[
        "neither",
        "new-only",
        "old-only",
        "both-new-wins",
        "new-empty-old-set-stays-empty",
        "old-empty-only",
        "new-set-old-empty",
    ],
)
def test_the_selector_reads_the_new_name_first_then_the_old_one(environ, wanted):
    assert standin.stand_in_value(environ) == wanted


def run_daemon_in_process(short_dir, monkeypatch, env):
    """Run the daemon main in this process with a counting stand for the real backend."""
    op = fake_op(short_dir, GOOD_OP)
    StandInOp.runs = 0
    monkeypatch.setattr(daemon, "harden", lambda: None)
    monkeypatch.setattr(daemon, "refuse_weak_ptrace_scope", lambda *a: None)
    monkeypatch.setattr(daemon, "KeyTable", lambda: KeyTable())
    monkeypatch.setattr(daemon, "make_op_checker", lambda path: StandInOp(op))
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEY_BROKER_STATUS", str(short_dir / "state" / "status"))
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(cfg, "MEASURED_PLATFORMS", frozenset({"darwin", "linux"}))
    config = write_config(short_dir, max_hours=0.0001)
    return daemon.main(["--config", str(config)])


@needs_a_served_platform
def test_the_old_selector_name_alone_still_serves_stand_in_values(
    short_dir, monkeypatch
):
    monkeypatch.delenv(NEW_NAME, raising=False)
    assert run_daemon_in_process(short_dir, monkeypatch, {OLD_NAME: "rehearsal"}) == 0
    assert StandInOp.runs == 0, "the real backend was read under the old name"


@needs_a_served_platform
def test_an_empty_new_selector_with_the_old_one_set_never_reads_the_backend(
    short_dir, monkeypatch
):
    env = {NEW_NAME: "", OLD_NAME: "rehearsal"}
    assert run_daemon_in_process(short_dir, monkeypatch, env) != 0
    assert StandInOp.runs == 0, "an empty selector fell through to the real backend"


@needs_a_served_platform
def test_an_empty_old_selector_alone_never_reads_the_backend(short_dir, monkeypatch):
    monkeypatch.delenv(NEW_NAME, raising=False)
    assert run_daemon_in_process(short_dir, monkeypatch, {OLD_NAME: ""}) != 0
    assert StandInOp.runs == 0


@needs_a_served_platform
def test_no_selector_reads_the_real_backend(short_dir, monkeypatch):
    monkeypatch.delenv(NEW_NAME, raising=False)
    monkeypatch.delenv(OLD_NAME, raising=False)
    assert run_daemon_in_process(short_dir, monkeypatch, {}) == 0
    assert StandInOp.runs == 1
