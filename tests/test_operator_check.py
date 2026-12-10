"""The `check` verb: offline validation that shows the paths and their sources."""

import os
import socket
import subprocess

import pytest

from keysteward import cli
from test_broker import write_config

USAGE = (
    "usage: keysteward {start|stop|status|check|get <SERVICE>|"
    "request <SERVICE> <METHOD> <PATH>}"
)
HELP_LINE = (
    "  check   validate the config offline and print the paths and where each came from"
)
LEFTOVER_WARNING = (
    "warning: the old ildan-keysteward distribution is installed in this "
    "environment; create a new environment for the new one"
)


class StoppedBeforeApproval(Exception):
    """Raised by the stand-in launch: `start` stops there, `check` never launches."""


@pytest.fixture
def homes(tmp_path, monkeypatch):
    """Clean XDG homes, so the family is decided by what the test plants."""
    for name in (
        "CLAUDECODE",
        "OPENCODE",
        "KEYSTEWARD_CONFIG",
        "KEYSTEWARD_SOCKET",
        "KEYSTEWARD_LOG",
        "KEYSTEWARD_STATUS",
        "KEY_BROKER_CONFIG",
        "KEY_BROKER_SOCKET",
        "KEY_BROKER_LOG",
        "KEY_BROKER_STATUS",
    ):
        monkeypatch.delenv(name, raising=False)
    config_home = tmp_path / "config-home"
    state_home = tmp_path / "state-home"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    return tmp_path, config_home, state_home


def plant_config(config_home, family, **fields):
    """A good config at the default location of the named family."""
    folder = config_home / ("keysteward" if family == "new" else "key-broker")
    folder.mkdir(parents=True)
    return write_config(folder, **fields)


@pytest.fixture
def run_verb(homes, capsys):
    """Run a `cli.main` verb and return its code and output."""

    def run(argv):
        code = cli.main(argv)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run


def check_run(run_verb):
    def run():
        return run_verb(["check"])

    return run


# -------- a good config in each family --------


@pytest.mark.parametrize("family", ["new", "old"])
def test_a_good_config_in_each_family_passes(run_verb, homes, family):
    _, config_home, _ = homes
    plant_config(config_home, family)
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 0
    assert f"family: {family}" in out
    assert "  config: " in out and "  socket: " in out
    assert out.splitlines()[-1] == "check: ok"
    assert err == ""


# -------- refusals --------


def test_a_missing_config_is_refused_for_the_new_family_path(run_verb, homes):
    _, config_home, _ = homes
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 1
    missing = config_home / "keysteward" / "config.toml"
    assert f"keysteward: no config file at {missing}" in err


def test_an_unknown_field_is_refused(run_verb, homes):
    _, config_home, _ = homes
    plant_config(config_home, "new", bogus=1)
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 1
    assert "keysteward: unknown config field bogus" in err


def test_a_world_writable_config_is_refused(run_verb, homes):
    _, config_home, _ = homes
    config = plant_config(config_home, "new")
    config.chmod(0o666)
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 1
    assert err.startswith("keysteward: ")


@pytest.mark.parametrize("variable", ["KEYSTEWARD_SOCKET", "KEY_BROKER_SOCKET"])
def test_a_named_socket_in_an_untrusted_folder_is_refused(
    run_verb, homes, monkeypatch, variable
):
    tmp_path, config_home, _ = homes
    plant_config(config_home, "new")
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o770)
    monkeypatch.setenv(variable, str(loose / "s.sock"))
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 1
    assert err.startswith("keysteward: ")
    assert "socket" in err


# -------- check never writes, connects or starts anything --------


def test_check_never_writes_or_opens_a_socket_or_starts_a_process(
    run_verb, homes, monkeypatch
):
    _, config_home, _ = homes
    plant_config(config_home, "new")

    def refuse(name):
        def call(*args, **kwargs):
            raise AssertionError(f"check called {name}")

        return call

    monkeypatch.setattr(os, "mkdir", refuse("os.mkdir"))
    monkeypatch.setattr(os, "makedirs", refuse("os.makedirs"))
    monkeypatch.setattr(subprocess, "Popen", refuse("subprocess.Popen"))
    monkeypatch.setattr(socket, "socket", refuse("socket.socket"))

    def snapshot(root):
        noted = {}
        for base, dirs, files in os.walk(root):
            for name in dirs:
                path = os.path.join(base, name)
                noted[os.path.relpath(path, root) + "/"] = (
                    os.lstat(path).st_mtime_ns,
                    b"",
                )
            for name in files:
                path = os.path.join(base, name)
                with open(path, "rb") as fh:
                    noted[os.path.relpath(path, root)] = (
                        os.lstat(path).st_mtime_ns,
                        fh.read(),
                    )
        return noted

    tmp_path, _, _ = homes
    before = snapshot(tmp_path)
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 0
    assert out.splitlines()[-1] == "check: ok"
    assert snapshot(tmp_path) == before


# -------- the summary block matches `start` --------


def test_check_prints_the_summary_block_exactly_like_start(
    run_verb, homes, monkeypatch, capsys
):
    _, config_home, _ = homes
    plant_config(config_home, "new")
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)

    def launch(paths):
        raise StoppedBeforeApproval

    monkeypatch.setattr(cli, "_launch", launch)
    try:
        cli.start()
    except StoppedBeforeApproval:
        pass
    start_out = capsys.readouterr().out
    begin = start_out.index("sanctioned tools this start will serve:")
    end = start_out.index("paths this start will use:")
    block = start_out[begin:end]
    assert block.startswith("sanctioned tools this start will serve:")
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 0
    assert block in out


# -------- the leftover-distribution warning --------


def test_the_leftover_warning_appears_only_when_patched_and_never_changes_the_code(
    run_verb, homes, monkeypatch
):
    _, config_home, _ = homes
    plant_config(config_home, "new")
    monkeypatch.setattr(cli, "leftover_distribution", lambda: True)
    check = check_run(run_verb)
    code, out, err = check()
    assert code == 0
    assert LEFTOVER_WARNING in out
    monkeypatch.setattr(cli, "leftover_distribution", lambda: False)
    code, out, err = check()
    assert code == 0
    assert LEFTOVER_WARNING not in out


# -------- argv handling --------


def test_extra_arguments_are_a_usage_refusal(run_verb):
    code, out, err = run_verb(["check", "extra"])
    assert code == 2
    assert USAGE in err


def test_an_option_before_the_verb_is_refused(run_verb):
    code, out, err = run_verb(["--opt", "check"])
    assert code == 2
    assert USAGE in err


def test_the_help_and_usage_name_check(run_verb):
    code, out, err = run_verb(["--help"])
    assert code == 0
    assert USAGE in out
    assert HELP_LINE in out


@pytest.fixture(autouse=True)
def common_umask():
    """The trust walk refuses group-writable folders, so a run under a 002 umask
    must not make the folders these tests plant."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def test_check_names_the_macos_service_the_clients_will_look_up(
    run_verb, homes, monkeypatch
):
    from keysteward import config as cfg
    from keysteward import mach

    _, config_home, _ = homes
    plant_config(config_home, "old")
    monkeypatch.setattr(cfg, "PLATFORM", "darwin")
    monkeypatch.setattr("sys.platform", "darwin")
    code, out, err = run_verb(["check"])
    assert code == 0, err
    from keysteward import client

    service = mach.service_name(client.socket_path())
    assert f"  service: {service} (instance: the socket path)" in out


def test_check_refuses_a_state_folder_start_would_refuse(run_verb, homes, monkeypatch):
    _, config_home, state_home = homes
    plant_config(config_home, "new")
    folder = state_home / "keysteward"
    folder.mkdir(parents=True)
    real_stat = os.stat

    def foreign_stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if str(path) == str(folder):
            values = list(tuple(info)[:10])
            values[4] = info.st_uid + 1  # st_uid: someone else owns this folder
            return os.stat_result(values)
        return info

    monkeypatch.setattr(os, "stat", foreign_stat)
    expected = f"{folder} must be owned by this user"
    code, out, err = run_verb(["check"])
    assert code == 1
    assert expected in err
    assert "check: ok" not in out


def test_check_accepts_a_missing_state_folder_and_never_changes_a_wide_one(
    run_verb, homes
):
    _, config_home, state_home = homes
    plant_config(config_home, "new")
    code, out, err = run_verb(["check"])
    assert code == 0 and not (state_home / "keysteward").exists()
    folder = state_home / "keysteward"
    folder.mkdir(parents=True)
    folder.chmod(0o775)
    code, out, err = run_verb(["check"])
    assert code == 0
    assert oct(folder.stat().st_mode & 0o777) == "0o775"
