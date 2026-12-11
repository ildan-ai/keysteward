"""start, stop and status as Python commands (they were shell scripts)."""

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict

import pytest

from keysteward import cli
from test_broker import (
    BROKER_ARGV,
    SENTINEL,
    START_ARGV,
    STATUS_ARGV,
    STOP_ARGV,
    needs_a_served_platform,
    serving_gap,
    start_env,
    toml_text,
    write_tool,
)

if sys.platform != "win32":
    from ptyrun import run_in_terminal


def pid_of(env: Dict[str, str]) -> int:
    pidfile = Path(env["XDG_STATE_HOME"]) / "keysteward" / "pid"
    return int(pidfile.read_text().splitlines()[0])


@pytest.fixture
def broker(short_dir):
    """A stand-in broker started by the start command; always stopped after."""
    gap = serving_gap()
    if gap:
        pytest.skip(gap)
    env = start_env(short_dir, KEYSTEWARD_STAND_IN_VALUE=SENTINEL)
    try:
        started = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
        assert started.returncode == 0, started.stderr
        yield env, started
    finally:
        stopped = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
        assert stopped.returncode == 0, (
            f"stop failed: returncode={stopped.returncode} "
            f"stdout={stopped.stdout!r} stderr={stopped.stderr!r}"
        )


def test_a_second_start_refuses_and_asks_for_no_second_approval(short_dir, broker):
    env, _ = broker
    again = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
    assert again.returncode == 1
    assert b"already running" in again.stderr
    # One read of the keys, so one prompt: the daemon announced itself once.
    log = Path(env["KEYSTEWARD_LOG"]).read_text()
    assert log.count("serving STAND-IN values") == 1


def test_start_refuses_for_a_marker_the_config_adds(short_dir):
    env = start_env(short_dir, MY_AGENT_MARKER="1")
    tool = write_tool(short_dir)
    config = Path(env["KEYSTEWARD_CONFIG"])
    config.write_text(
        toml_text(
            {
                "services": ["EXAMPLE_API_KEY"],
                "get_services": ["EXAMPLE_API_KEY"],
                "sanctioned": {
                    "my-llm-cli": {
                        "path": str(tool),
                        "services": ["EXAMPLE_API_KEY"],
                    }
                },
                "agent_env_markers": ["MY_AGENT_MARKER"],
            }
        )
    )
    result = run_in_terminal(START_ARGV, capture_output=True, env=env, timeout=60)
    assert result.returncode == 1
    assert b"operator's act" in result.stderr
    assert not (short_dir / "state" / "keysteward" / "pid").exists()


def test_the_started_broker_is_its_own_session_so_a_closing_terminal_cannot_stop_it(
    broker,
):
    env, _ = broker
    pid = pid_of(env)
    assert os.getsid(pid) == pid
    assert os.getpgid(pid) == pid
    assert os.getsid(pid) != os.getsid(os.getpid())


def test_start_prints_what_it_will_trust_before_it_asks_for_the_approval(broker):
    _, started = broker
    out = started.stdout.decode()
    assert "my-llm-cli" in out
    assert out.index("my-llm-cli") < out.index("approve the 1Password prompt")


def test_no_output_of_the_commands_or_the_log_holds_a_value(short_dir, broker):
    env, started = broker
    status = subprocess.run(STATUS_ARGV, capture_output=True, env=env, timeout=60)
    log = Path(env["KEYSTEWARD_LOG"]).read_text()
    for text in (started.stdout, started.stderr, status.stdout, status.stderr):
        assert SENTINEL.encode() not in text
    assert SENTINEL not in log


@needs_a_served_platform
def test_stop_never_signals_a_process_whose_start_time_does_not_match(short_dir):
    """A recycled pid that runs the broker's command line is still not signalled."""
    env = start_env(short_dir)
    config = env["KEYSTEWARD_CONFIG"]
    other = subprocess.Popen(
        [*BROKER_ARGV, "--config", config],
        env=env,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 20
        while (
            not Path(env["KEYSTEWARD_STATUS"]).exists() and time.monotonic() < deadline
        ):
            time.sleep(0.1)
        command = cli._ps(other.pid, "command")
        state = Path(env["XDG_STATE_HOME"]) / "keysteward"
        state.mkdir(parents=True, exist_ok=True)
        (state / "pid").write_text(
            f"{other.pid}\nThu Jan  1 00:00:00 1970\n{command}\n"
        )
        result = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
        assert result.returncode == 0
        assert b"nothing was signalled" in result.stdout
        assert other.poll() is None
        assert not (state / "pid").exists()
    finally:
        other.send_signal(signal.SIGTERM)
        other.wait(timeout=20)


def test_stop_never_signals_a_program_that_is_not_the_daemon(short_dir):
    env = start_env(short_dir)
    sleeper = subprocess.Popen(["sleep", "300"])
    try:
        state = Path(env["XDG_STATE_HOME"]) / "keysteward"
        state.mkdir(parents=True)
        started = cli._ps(sleeper.pid, "lstart")
        command = cli._ps(sleeper.pid, "command")
        (state / "pid").write_text(f"{sleeper.pid}\n{started}\n{command}\n")
        result = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
        assert b"nothing was signalled" in result.stdout
        assert sleeper.poll() is None
    finally:
        sleeper.kill()
        sleeper.wait()


def test_stop_with_no_pid_file_says_so(short_dir):
    env = start_env(short_dir)
    result = run_in_terminal(STOP_ARGV, capture_output=True, env=env, timeout=60)
    assert result.returncode == 0
    assert result.stdout == b"keysteward is not running\n"


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("/usr/bin/python3 -I -m keysteward.daemon", True),
        ("/opt/py/bin/python3.14 -m keysteward.daemon --config x", True),
        ("/usr/bin/python3 -c print('keysteward.daemon')", False),
        ("/usr/bin/vim notes -m keysteward.daemon", False),
        ("/usr/bin/python3 script.py -m keysteward.daemon", False),
        ("", False),
    ],
)
def test_the_daemon_is_recognised_by_shape_not_by_a_word(command, expected):
    assert cli.runs_daemon(command) is expected


STARTED_ARGV = ("/usr/bin/python3", "-I", "-m", "keysteward.daemon")


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (STARTED_ARGV, True),
        (
            ("/Library/Frameworks/Python.framework/Versions/3.14/bin/Python",)
            + STARTED_ARGV[1:],
            True,
        ),
        (("/opt/py/bin/python3.14",) + STARTED_ARGV[1:], True),
        # A code-carrying flag between the interpreter and `-m` (flag-like words only).
        (
            (
                "/usr/bin/python3",
                "-I",
                "-c",
                "-exec(open('x').read())",
                "-m",
                "keysteward.daemon",
            ),
            False,
        ),
        (("/usr/bin/python3", "-c", "-exec(1)", "-m", "keysteward.daemon"), False),
        # Not the exact shape `start` runs: no -I, extra words, another module, joined flags.
        (("/usr/bin/python3", "-m", "keysteward.daemon"), False),
        (STARTED_ARGV + ("--config", "x"), False),
        (("/usr/bin/python3", "-I", "-u", "-m", "keysteward.daemon"), False),
        (("/usr/bin/python3", "-I", "-m", "keysteward.daemon.extra"), False),
        (("/usr/bin/python3", "-Im", "keysteward.daemon"), False),
        (("/usr/bin/python3", "-I", "-m"), False),
        (("/usr/bin/vim",) + STARTED_ARGV[1:], False),
        ((), False),
    ],
)
def test_the_started_daemon_is_recognised_by_its_exact_argument_vector(argv, expected):
    assert cli.starts_daemon_argv(argv) is expected


def test_the_status_command_prints_the_hint_when_nothing_runs(short_dir):
    env = start_env(short_dir)
    result = subprocess.run(STATUS_ARGV, capture_output=True, env=env, timeout=60)
    assert result.returncode == 2
    assert re.search(rb"keysteward start", result.stderr)


def _record_ps_argv(monkeypatch):
    """Capture every argv the cli hands to subprocess.run, answering like an empty ps."""
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    return seen


def test_ps_field_read_is_not_cut_at_80_columns(monkeypatch):
    # With no terminal, a BSD or procps ps cuts the command column at 80 columns
    # unless -ww is given, and a cut command no longer matches the daemon's shape.
    seen = _record_ps_argv(monkeypatch)
    cli._ps(1, "command")
    assert seen and seen[0][0] == "ps"
    assert "-ww" in seen[0]


def test_process_listing_is_not_cut_at_80_columns(monkeypatch):
    seen = _record_ps_argv(monkeypatch)
    cli._running_broker_pid()
    assert seen and seen[0][0] == "ps"
    assert "-ww" in seen[0]
