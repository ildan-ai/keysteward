"""Session checks beside the agent markers at start, stop and in the daemon.

The command-level checks are tested in-process through fakes that record what
the commands pass to `session.verify_start` and `session.verify_daemon`, and
end to end through the subprocess entry points, once with a pipe for stdin (no
terminal) and once in a real pseudo-terminal. Every refusal names its reason as
`(why=...)` with the reason from the closed list.
"""

import subprocess
import sys
from typing import List, Tuple

import pytest

REAL_SESSION_CHECKS = True

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="the session checks are POSIX only"
)

from keysteward import cli, daemon  # noqa: E402
from keysteward import config as cfgmod  # noqa: E402
from keysteward.cli import START_REFUSAL  # noqa: E402
from old_names import OLD_FOLDER  # noqa: E402
from test_broker import (  # noqa: E402
    START_ARGV,
    STOP_ARGV,
    start_env,
    write_config,
    write_config_text,
)

STOP_REFUSAL = (
    "refusing: stopping keysteward cuts key access for every tool; the operator runs it"
)
# An absolute plain path a config may add as an agent program.
PLANTED = "/opt/tools/my-agent"


class Launched(Exception):
    """Raised by the stand-in launch: a passing start would reach this."""


class Fakes:
    """Recording stand-ins for the two verify entry points the commands call.

    `refusals` maps the tuple of extra programs a call passes to the reason to
    raise for it, so one stand-in can pass the built-in call and refuse the
    config-added one.
    """

    def __init__(self):
        self.calls: List[Tuple[str, tuple]] = []
        self.refusals = {}
        self.daemon_boom = False

    def install(self, monkeypatch):
        from keysteward import session

        def verify_start(extra_programs=(), **kwargs):
            extra = tuple(extra_programs)
            self.calls.append(("start", extra))
            if extra in self.refusals:
                raise session.SessionRefusal(self.refusals[extra])

        def verify_daemon(extra_programs=(), **kwargs):
            extra = tuple(extra_programs)
            self.calls.append(("daemon", extra))
            if self.daemon_boom:
                raise RuntimeError("the daemon must not run a session check here")
            if extra in self.refusals:
                raise session.SessionRefusal(self.refusals[extra])

        monkeypatch.setattr(session, "verify_start", verify_start)
        monkeypatch.setattr(session, "verify_daemon", verify_daemon)
        return session


def clear_markers(monkeypatch) -> None:
    for name in ("CLAUDECODE", "OPENCODE", "KEYSTEWARD_STAND_IN_VALUE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def start_run(tmp_path, monkeypatch, capsys):
    """Run `start` in-process up to the launch, and return what it printed."""
    clear_markers(monkeypatch)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)

    def launch(paths):
        raise Launched

    monkeypatch.setattr(cli, "_launch", launch)

    def run():
        try:
            cli.start()
        except Launched:
            pass
        return capsys.readouterr()

    return run


@pytest.fixture
def stop_run(tmp_path, monkeypatch, capsys):
    """Run `stop` in-process with no broker running, and return code and text."""
    clear_markers(monkeypatch)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(tmp_path)))

    def run():
        code = cli.stop()
        return code, capsys.readouterr()

    return run


def assert_no_state(base) -> None:
    # A refusal must leave no folder behind, under either name.
    assert not (base / "state" / OLD_FOLDER).exists()
    assert not (base / "state" / "keysteward").exists()


# -------- the commands refuse with the reason --------


def test_start_refuses_with_the_reason_and_leaves_no_state(
    start_run, tmp_path, monkeypatch
):
    fakes = Fakes()
    fakes.refusals = {(): "no-terminal"}
    fakes.install(monkeypatch)
    captured = start_run()
    assert captured.err == f"{START_REFUSAL} (why=no-terminal)\n"
    assert_no_state(tmp_path)


def test_start_asks_for_the_config_added_agent_programs(
    start_run, tmp_path, monkeypatch
):
    fakes = Fakes()
    fakes.refusals = {(PLANTED,): "agent-ancestor"}
    fakes.install(monkeypatch)

    real = cfgmod.load_config

    class WithAgentPrograms:
        agent_programs = (PLANTED,)

        def __getattr__(self, name):
            return getattr(self._real, name)

    def wrapped(path, **kwargs):
        proxy = WithAgentPrograms()
        proxy._real = real(path, **kwargs)
        return proxy

    monkeypatch.setattr(cfgmod, "load_config", wrapped)
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(tmp_path)))
    captured = start_run()
    assert captured.err == f"{START_REFUSAL} (why=agent-ancestor)\n"
    assert fakes.calls == [("start", ()), ("start", (PLANTED,))]
    assert_no_state(tmp_path)


def test_start_checks_the_session_before_it_reads_the_config(
    start_run, tmp_path, monkeypatch
):
    """A config that cannot be loaded cannot switch the built-in checks off."""
    fakes = Fakes()
    fakes.install(monkeypatch)
    real = cfgmod.load_config

    def wrapped(path, **kwargs):
        fakes.calls.append(("config",))
        return real(path, **kwargs)

    monkeypatch.setattr(cfgmod, "load_config", wrapped)
    monkeypatch.setenv(
        "KEYSTEWARD_CONFIG", str(write_config_text(tmp_path, "services = ["))
    )
    captured = start_run()
    assert fakes.calls == [("start", ()), ("config",)]
    assert "no config file at" not in captured.err
    assert "not valid TOML" in captured.err
    assert "why=" not in captured.err


def test_stop_refuses_with_the_reason(stop_run, monkeypatch):
    fakes = Fakes()
    fakes.refusals = {(): "no-terminal"}
    fakes.install(monkeypatch)
    code, captured = stop_run()
    assert code == 1
    assert captured.err == f"{STOP_REFUSAL} (why=no-terminal)\n"


def test_stop_lives_with_a_config_it_cannot_load(stop_run, tmp_path, monkeypatch):
    """A broken config leaves the built-in checks: stop still does its work."""
    fakes = Fakes()
    fakes.install(monkeypatch)
    monkeypatch.setenv(
        "KEYSTEWARD_CONFIG", str(write_config_text(tmp_path, "services = ["))
    )
    code, captured = stop_run()
    assert code == 0
    assert captured.out == "keysteward is not running\n"
    assert fakes.calls == [("start", ()), ("start", ())]


def test_the_claudecode_marker_refuses_before_any_session_check(
    tmp_path, monkeypatch, capsys
):
    fakes = Fakes()
    fakes.install(monkeypatch)
    clear_markers(monkeypatch)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(tmp_path)))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.start() == 1
    assert fakes.calls == []
    assert capsys.readouterr().err == f"{START_REFUSAL}\n"


# -------- the subprocess entry points --------


def as_bytes(value) -> bytes:
    return value if isinstance(value, bytes) else str(value).encode()


def fields(result):
    """(code, stdout, stderr) from a CompletedProcess or a (code, out, err)."""
    if isinstance(result, tuple):
        code, out, err = result
        return code, as_bytes(out), as_bytes(err)
    return result.returncode, as_bytes(result.stdout), as_bytes(result.stderr)


@pytest.mark.parametrize("script", [START_ARGV, STOP_ARGV], ids=["start", "stop"])
def test_a_piped_stdin_says_no_terminal_and_starts_nothing(script, short_dir):
    env = start_env(short_dir)
    result = subprocess.run(
        script,
        input=b"",
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert result.returncode == 1
    why = result.stderr.rstrip().split(b"\n")[-1]
    assert why.endswith(b"(why=no-terminal)")
    assert not (short_dir / "state" / OLD_FOLDER).exists()
    assert not (short_dir / "state" / "keysteward").exists()


def test_start_in_a_terminal_gets_past_the_session_checks(short_dir):
    """In a real terminal no `why=` is printed; a missing config is the next word."""
    from ptyrun import run_in_terminal

    env = start_env(
        short_dir, KEYSTEWARD_CONFIG=str(short_dir / "absent" / "config.toml")
    )
    code, out, err = fields(run_in_terminal(START_ARGV, env=env, capture_output=True))
    assert b"why=" not in err and b"why=" not in out
    assert b"no config file at" in err


def test_stop_in_a_terminal_gets_past_the_session_checks(short_dir):
    from ptyrun import run_in_terminal

    env = start_env(
        short_dir, KEYSTEWARD_CONFIG=str(short_dir / "absent" / "config.toml")
    )
    code, out, err = fields(run_in_terminal(STOP_ARGV, env=env, capture_output=True))
    assert b"why=" not in err and b"why=" not in out
    assert code == 0
    assert b"keysteward is not running" in out


# -------- the daemon --------


@pytest.fixture
def daemon_call(short_dir, monkeypatch, capsys):
    """Run `daemon.main` in-process with a plain environment and a real config."""
    clear_markers(monkeypatch)
    monkeypatch.setenv("XDG_STATE_HOME", str(short_dir / "state"))
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(write_config(short_dir)))
    monkeypatch.setenv("KEYSTEWARD_LOG", str(short_dir / "broker.log"))
    reads: List[str] = []

    def watch_reads(*args, **kwargs):
        reads.append("read")

    monkeypatch.setattr(daemon, "read_keys", watch_reads)
    # The real daemon.harden would make this test process non-dumpable
    # (PR_SET_DUMPABLE 0) and its exe link unreadable, which every later
    # test that checks ancestry would then refuse as unreadable.
    monkeypatch.setattr(daemon, "harden", lambda: None)

    def run(argv=()):
        code = daemon.main(["--config", str(short_dir / "config.toml"), *argv])
        return code, reads, capsys.readouterr()

    return run


def test_a_daemon_refusal_returns_two_and_reads_no_keys(daemon_call, monkeypatch):
    fakes = Fakes()
    fakes.refusals = {(): "no-terminal"}
    fakes.install(monkeypatch)
    code, reads, captured = daemon_call()
    assert reads == []
    assert code == 2
    assert "why=no-terminal" in captured.err


def test_a_stand_in_daemon_runs_no_session_check(daemon_call, monkeypatch):
    fakes = Fakes()
    fakes.daemon_boom = True
    fakes.install(monkeypatch)
    monkeypatch.setenv("KEYSTEWARD_STAND_IN_VALUE", "")
    code, reads, captured = daemon_call()
    assert fakes.calls == []
    assert code == 2
    # The refusal text before the backend differs by platform.
    assert "why=" not in captured.err
