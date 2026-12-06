"""Tests for the test-suite guard that finds leaked broker daemon processes.

The guard module itself lives in ``tests/daemon_guard.py`` and is imported by
bare module name, like the other test helpers.
"""

import os
import subprocess
import sys
from typing import Callable, Dict, Set

import daemon_guard

DAEMON_LINE = "  1444 /usr/bin/python3 -I -m keysteward.daemon --config x"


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
