"""Tests for the test-suite guard that finds leaked broker daemon processes.

The guard module itself lives in ``tests/daemon_guard.py`` and is imported by
bare module name, like the other test helpers.
"""

import os
import signal
import subprocess
import sys
import time
import uuid
from typing import Callable, Dict, Set

import pytest

import daemon_guard

if sys.platform != "win32":
    from ptyrun import run_in_terminal
    from test_broker import START_ARGV, STOP_ARGV, needs_a_served_platform, start_env

DAEMON_LINE = "  1444 /usr/bin/python3 -I -m keysteward.daemon --config x"

on_linux = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads /proc on Linux"
)


def _fake_clock() -> tuple:
    """A list-based clock; the returned sleep advances it by 0.1 per call."""
    state = [0.0]

    def now() -> float:
        return state[0]

    def sleep(seconds: float) -> None:
        state[0] += seconds

    return now, sleep


def test_daemon_pids_parses_listing_and_skips_own_pid_and_junk() -> None:
    listing = "\n".join(
        [
            DAEMON_LINE,
            "   77 /usr/bin/vim notes",
            "  500 /usr/bin/python3 -m keysteward.daemon --config y",  # own pid
            "garbage",
        ]
    )
    pids: Dict[int, str] = daemon_guard.daemon_pids(listing, own_pid=500)
    assert pids == {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"}


def test_leaked_daemons_returns_immediately_when_nothing_new() -> None:
    before: Set[int] = {11, 12}
    now, sleep = _fake_clock()
    calls = []

    def list_daemons() -> Dict[int, str]:
        calls.append(1)
        return {11: "python -m keysteward.daemon", 12: "python -m keysteward.daemon"}

    leaked = daemon_guard.leaked_daemons(
        before, list_daemons, wait=10.0, now=now, sleep=sleep
    )
    assert leaked == {}
    assert len(calls) == 1  # single poll, no waiting needed


def test_leaked_daemons_returns_empty_when_daemon_exits_during_wait() -> None:
    before: Set[int] = {10}
    now, sleep = _fake_clock()
    polls: list = []

    def list_daemons() -> Dict[int, str]:
        polls.append(1)
        if len(polls) <= 2:
            return {
                10: "python -m keysteward.daemon",
                999: "/usr/bin/python3 -m keysteward.daemon --config x",
            }
        return {10: "python -m keysteward.daemon"}

    leaked = daemon_guard.leaked_daemons(
        before, list_daemons, wait=10.0, now=now, sleep=sleep
    )
    assert leaked == {}
    assert len(polls) == 3
    assert now() < 10.0


def _read_env_fake(environments: Dict[int, str]) -> Callable[[int], str]:
    """A read_env fake returning each pid's environment text ("" when absent)."""

    def read_env(pid: int) -> str:
        return environments.get(pid, "")

    return read_env


def test_reap_owned_kills_pid_whose_environment_contains_token() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked,
        "secret-token",
        _read_env_fake({1444: f"{daemon_guard.SESSION_ENV}=secret-token"}),
        kill,
    )
    assert killed == [1444]
    assert reaped == {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    assert foreign == {}


def test_reap_owned_leaves_foreign_daemon_unharmed() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {77: "/usr/bin/vim notes"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked, "secret-token", _read_env_fake({77: "EDITOR=vim"}), kill
    )
    assert killed == []
    assert reaped == {}
    assert foreign == {77: "/usr/bin/vim notes"}


def test_reap_owned_treats_unreadable_environment_as_foreign() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon"}

    def read_env(pid: int) -> str:
        return ""

    reaped, foreign = daemon_guard.reap_owned(leaked, "secret-token", read_env, kill)
    assert killed == []
    assert reaped == {}
    assert foreign == {1444: "/usr/bin/python3 -m keysteward.daemon"}


def test_reap_owned_empty_token_never_matches() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked, "", _read_env_fake({1444: "x"}), kill
    )
    assert killed == []
    assert reaped == {}
    assert foreign == {1444: "/usr/bin/python3 -m keysteward.daemon"}


def test_reap_owned_mixed_batch_kills_only_owned_once() -> None:
    killed: list = []
    commands: Dict[int, str] = {
        1444: "/usr/bin/python3 -m keysteward.daemon --config x",
        77: "/usr/bin/vim notes",
    }

    def kill(pid: int) -> None:
        killed.append(pid)

    environments: Dict[int, str] = {
        1444: f"{daemon_guard.SESSION_ENV}=secret-token",
        77: "TOKEN=other",
    }
    reaped, foreign = daemon_guard.reap_owned(
        commands, "secret-token", _read_env_fake(environments), kill
    )
    assert killed == [1444]
    assert reaped == {1444: commands[1444]}
    assert foreign == {77: commands[77]}


def test_reap_owned_process_lookup_error_still_counts_as_reaped() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)
        raise ProcessLookupError

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked,
        "secret-token",
        _read_env_fake({1444: f"{daemon_guard.SESSION_ENV}=secret-token"}),
        kill,
    )
    assert killed == [1444]
    assert reaped == {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    assert foreign == {}


def test_leaked_daemons_reports_pid_that_never_exits_and_stops_polling() -> None:
    before: Set[int] = set()
    now, sleep = _fake_clock()
    sleeps: list = []

    def advancing_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        sleep(seconds)

    def list_daemons() -> Dict[int, str]:
        return {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"}

    leaked = daemon_guard.leaked_daemons(
        before, list_daemons, wait=10.0, now=now, sleep=advancing_sleep
    )
    assert leaked == {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"}
    assert now() >= 10.0
    assert len(sleeps) < 200


def test_reap_owned_does_not_match_the_token_under_another_variable() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked,
        "secret-token",
        _read_env_fake({1444: "OTHER_VAR=secret-token HOME=/tmp"}),
        kill,
    )
    assert killed == []
    assert reaped == {}
    assert foreign == {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}


def test_reap_owned_does_not_match_a_longer_value() -> None:
    killed: list = []

    def kill(pid: int) -> None:
        killed.append(pid)

    leaked: Dict[int, str] = {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}
    reaped, foreign = daemon_guard.reap_owned(
        leaked,
        "secret-token",
        _read_env_fake({1444: f"{daemon_guard.SESSION_ENV}=secret-token-extra"}),
        kill,
    )
    assert killed == []
    assert reaped == {}
    assert foreign == {1444: "/usr/bin/python3 -m keysteward.daemon --config x"}


def test_the_process_listing_keeps_a_long_command_line_whole(monkeypatch) -> None:
    """A narrow COLUMNS must not cut a command line: the daemon match reads its tail."""
    monkeypatch.setenv("COLUMNS", "80")
    tail = "tail-" + "x" * 200
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", "import time; time.sleep(60)", tail]
    )
    try:
        lines = [
            line
            for line in daemon_guard.process_listing().splitlines()
            if line.strip().startswith(f"{child.pid} ")
        ]
        assert len(lines) == 1 and lines[0].endswith(tail), lines
    finally:
        child.kill()
        child.wait()


def test_process_environment_reads_a_real_childs_variable() -> None:
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys, time; print('ready', flush=True); time.sleep(30)",
        ],
        env={**os.environ, "DAEMON_GUARD_PROBE": "probe-value-123"},
        stdout=subprocess.PIPE,
    )
    try:
        line = child.stdout.readline()
        assert line == b"ready\n"
        env_text = daemon_guard.process_environment(child.pid)
        assert "DAEMON_GUARD_PROBE=probe-value-123" in env_text
    finally:
        child.stdout.close()
        child.kill()
        child.wait()


def test_kill_group_uses_killpg(monkeypatch) -> None:
    calls: list = []
    monkeypatch.setattr(
        os,
        "killpg",
        lambda pid, sig: calls.append(("killpg", pid, sig)),
    )
    monkeypatch.setattr(os, "kill", lambda pid, sig: calls.append(("kill", pid, sig)))
    daemon_guard.kill_group(1444)
    assert calls == [("killpg", 1444, signal.SIGKILL)]


def test_kill_group_falls_back_to_kill_when_the_group_is_gone(monkeypatch) -> None:
    calls: list = []

    def raise_gone(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", raise_gone)
    monkeypatch.setattr(os, "kill", lambda pid, sig: calls.append(("kill", pid, sig)))
    daemon_guard.kill_group(1444)
    assert calls == [("kill", 1444, signal.SIGKILL)]


def test_kill_group_swallows_a_gone_group_and_a_gone_process(monkeypatch) -> None:
    calls: list = []

    def raise_gone(pid, sig):
        calls.append((pid, sig))
        raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", raise_gone)
    monkeypatch.setattr(os, "kill", raise_gone)
    daemon_guard.kill_group(1444)  # must not raise
    assert calls == [(1444, signal.SIGKILL), (1444, signal.SIGKILL)]


def test_watch_owner_polls_until_the_owner_dies_then_reaps_owned_daemons() -> None:
    now, sleep = _fake_clock()
    alive_polls: list = []

    def alive(pid: int) -> bool:
        alive_polls.append(pid)
        return len(alive_polls) <= 2  # alive twice, then gone

    commands: Dict[int, str] = {
        1444: "/usr/bin/python3 -I -m keysteward.daemon --config x",
        77: "/usr/bin/vim notes",
    }
    environments: Dict[int, str] = {
        1444: f"{daemon_guard.SESSION_ENV}=secret-token",
        77: "EDITOR=vim",
    }
    killed: list = []
    reaped = daemon_guard.watch_owner(
        500,
        "secret-token",
        poll=0.1,
        alive=alive,
        list_daemons=lambda: dict(commands),
        read_env=_read_env_fake(environments),
        kill=killed.append,
        sleep=sleep,
    )
    assert reaped == {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"}
    assert killed == [1444]  # the foreign daemon is never touched
    assert alive_polls == [500, 500, 500]  # two live polls, then one that is gone
    assert now() == 0.2  # two polls at 0.1 each


def test_owned_by_session_matches_the_token_in_the_environment() -> None:
    assert daemon_guard.owned_by_session(
        1444,
        "secret-token",
        _read_env_fake({1444: f"{daemon_guard.SESSION_ENV}=secret-token"}),
        lambda pid: [],
        ["/tmp"],
    )


def test_owned_by_session_matches_an_open_file_under_a_temp_root() -> None:
    assert daemon_guard.owned_by_session(
        1444,
        "secret-token",
        _read_env_fake({1444: "HOME=/srv/op"}),
        lambda pid: ["/private/tmp/pytest-of-op/state/config.toml"],
        ["/tmp", "/private/tmp"],
    )


def test_owned_by_session_leaves_a_home_logs_daemon_alone() -> None:
    """The operator's real daemon writes its files under Library/Logs."""
    assert not daemon_guard.owned_by_session(
        77,
        "secret-token",
        _read_env_fake({77: "HOME=/srv/op"}),
        lambda pid: ["/srv/op/Library/Logs/key-broker/broker.log"],
        ["/tmp", "/private/tmp"],
    )


def test_owned_by_session_never_claims_the_real_log_holder_with_a_temp_file() -> None:
    """The operator's real log wins over any temp file the daemon holds."""
    assert not daemon_guard.owned_by_session(
        77,
        "secret-token",
        _read_env_fake({77: "HOME=/srv/op"}),
        lambda pid: ["/srv/op/Library/Logs/key-broker.log", "/private/tmp/ss.x/sock"],
        ["/tmp", "/private/tmp"],
    )


def test_owned_by_session_never_claims_the_new_name_log_holder_either() -> None:
    """A broker on the project-named log is the operator's real one too."""
    assert not daemon_guard.owned_by_session(
        77,
        "secret-token",
        _read_env_fake({77: "HOME=/srv/op"}),
        lambda pid: ["/srv/op/Library/Logs/keysteward.log", "/private/tmp/ss.x/sock"],
        ["/tmp", "/private/tmp"],
    )


def test_owned_by_session_claims_a_token_holder_even_with_the_real_log() -> None:
    """The token proves the daemon is ours, even when it holds the real log."""
    assert daemon_guard.owned_by_session(
        1444,
        "secret-token",
        _read_env_fake({1444: f"{daemon_guard.SESSION_ENV}=secret-token"}),
        lambda pid: ["/srv/op/Library/Logs/key-broker.log"],
        ["/tmp"],
    )


def test_session_leftovers_kills_only_the_owned_leftovers() -> None:
    now, sleep = _fake_clock()
    commands: Dict[int, str] = {
        1444: "/usr/bin/python3 -I -m keysteward.daemon --config x",
        77: "/usr/bin/vim notes",
    }
    killed: list = []
    killed_map = daemon_guard.session_leftovers(
        set(),
        lambda: dict(commands),
        lambda pid: pid == 1444,
        killed.append,
        wait=0.2,
        now=now,
        sleep=sleep,
    )
    assert killed == [1444]
    assert killed_map == {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"}


def test_session_leftovers_returns_empty_when_everything_exited() -> None:
    now, sleep = _fake_clock()
    killed_map = daemon_guard.session_leftovers(
        {1444},
        lambda: {1444: "/usr/bin/python3 -I -m keysteward.daemon --config x"},
        lambda pid: True,
        lambda pid: None,
        wait=0.2,
        now=now,
        sleep=sleep,
    )
    assert killed_map == {}


HARDENED_CHILD = (
    "import ctypes, sys, time\n"
    "ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\n"
    "print('ready', flush=True)\n"
    "time.sleep(120)\n"
)


def _start_hardened_child(token: str) -> subprocess.Popen:
    """A child that made itself non-dumpable, started inside the session mark."""
    with daemon_guard.marked(token):
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", HARDENED_CHILD],
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
    assert child.stdout is not None
    assert child.stdout.readline().strip() == b"ready"
    return child


@on_linux
@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every process")
def test_a_non_dumpable_child_is_still_recognised_by_the_session_mark() -> None:
    token = uuid.uuid4().hex
    child = _start_hardened_child(token)
    try:
        environment = daemon_guard.process_environment(child.pid)
        assert "PYTEST_DAEMON_GUARD_SESSION" not in environment, (
            "the environment of a non-dumpable process was readable here"
        )
        assert daemon_guard._has_session_entry(environment, token)
        assert not daemon_guard._has_session_entry(environment, uuid.uuid4().hex)
    finally:
        daemon_guard.kill_group(child.pid)
        child.wait()


@on_linux
def test_reap_owned_kills_a_non_dumpable_child_of_this_session_only() -> None:
    token = uuid.uuid4().hex
    child = _start_hardened_child(token)
    try:
        leaked = {child.pid: "hardened child"}
        reaped, foreign = daemon_guard.reap_owned(
            leaked,
            uuid.uuid4().hex,
            daemon_guard.process_environment,
            daemon_guard.kill_group,
        )
        assert (reaped, child.poll()) == ({}, None) and foreign == leaked
        reaped, foreign = daemon_guard.reap_owned(
            leaked,
            token,
            daemon_guard.process_environment,
            daemon_guard.kill_group,
        )
        assert reaped == leaked and foreign == {}
        assert child.wait(timeout=10) == -signal.SIGKILL
    finally:
        daemon_guard.kill_group(child.pid)
        child.wait()


@needs_a_served_platform
def test_a_real_watcher_reaps_the_daemon_when_its_owner_is_killed(short_dir):
    """A daemon started by an owner that is SIGKILLed does not outlive it."""
    token = uuid.uuid4().hex
    env = start_env(short_dir, **{daemon_guard.SESSION_ENV: token})
    owner = subprocess.Popen(
        [sys.executable, "-I", "-c", "import time; time.sleep(120)"]
    )
    watcher = None
    daemon_pid = None
    try:
        with daemon_guard.marked(token):
            started = run_in_terminal(
                START_ARGV, capture_output=True, env=env, timeout=60
            )
        assert started.returncode == 0, started.stderr
        daemons = daemon_guard.current_daemons()
        daemon_pid = next(
            pid
            for pid in sorted(daemons)
            if daemon_guard._has_session_entry(
                daemon_guard.process_environment(pid), token
            )
        )
        watcher = daemon_guard.start_watcher(owner.pid, token)
        os.kill(owner.pid, signal.SIGKILL)
        owner.wait()
        deadline = time.monotonic() + 15
        while (
            daemon_pid in daemon_guard.current_daemons() and time.monotonic() < deadline
        ):
            time.sleep(0.1)
        assert daemon_pid not in daemon_guard.current_daemons()
    finally:
        if daemon_pid is not None:
            daemon_guard.kill_group(daemon_pid)
        run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
        owner.kill()
        owner.wait()
        if watcher is not None:
            watcher.terminate()
            watcher.wait()
