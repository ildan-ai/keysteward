"""The one set of files, the variables and who agrees with whom about the paths."""

import contextlib
import os
import socket
import sys
from pathlib import Path

import pytest

from keysteward import cli, client, daemon, family, mach
from keysteward import config as cfg
from keysteward.errors import NotRunning
from old_names import OLD_PATH_VARIABLES
from test_broker import write_config

LABELS = ("config", "socket", "status", "log")
NEW = {"folder": "keysteward", "socket": "keysteward.sock", "log": "keysteward.log"}


class Stopped(Exception):
    """Raised by the stand-in launch, as tests/test_start_paths.py does."""


def defaults(state_home):
    """The default paths, as the spec names them."""
    state = Path(state_home) / NEW["folder"]
    log = (
        Path.home() / "Library" / "Logs" / NEW["log"]
        if sys.platform == "darwin"
        else state / NEW["log"]
    )
    return {
        "state": str(state),
        "socket": str(state / "run" / NEW["socket"]),
        "log": str(log),
        "status": str(state / "status"),
        "pid": str(state / "pid"),
    }


def as_paths(res):
    """The resolution's paths as plain strings."""
    return {
        "state": res.state,
        "socket": res.socket.value,
        "log": res.log.value,
        "status": res.status.value,
        "pid": res.pid,
    }


def plant(config_home, folder=NEW["folder"]):
    (config_home / folder).mkdir(parents=True)
    return write_config(config_home / folder)


def run_check(capsys):
    code = cli.check()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def check_socket_line(out):
    line = next(line for line in out.splitlines() if line.startswith("  socket: "))
    return line[len("  socket: ") :].rsplit(" (", 1)[0]


# --------------------------- the path table --------------------------------


@pytest.mark.parametrize("planted", [True, False])
def test_the_path_table(xdg, capsys, planted):
    config_home, state_home = xdg
    if planted:
        plant(config_home)
    res = family.resolve()
    assert res.config.origin == "default" and res.config.name is None
    assert as_paths(res) == defaults(state_home)
    for label in ("socket", "log", "status"):
        assert getattr(res, label).origin == "default"
    if not planted:
        code, _, err = run_check(capsys)
        assert code == 1
        assert f"no config file at {res.config.value}" in err


def test_an_empty_value_counts_as_unset(xdg, monkeypatch, tmp_path):
    monkeypatch.setenv("KEYSTEWARD_SOCKET", "")
    choice = family.resolve().socket
    assert choice.name is None and choice.origin == "default"
    assert choice.value == defaults(xdg[1])["socket"]


# --------------------------- one path at a time ----------------------------


def test_a_variable_moves_one_path_only(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home)
    moved = str(config_home / "moved.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", moved)
    res = family.resolve()
    assert res.socket.value == moved and res.socket.origin == "variable"
    assert res.config.origin == "default"
    assert res.state == str(state_home / NEW["folder"])
    _, out, _ = run_check(capsys)
    assert f"socket: {moved} (set by KEYSTEWARD_SOCKET)" in out


def test_each_variable_alone_sets_its_path(xdg, monkeypatch, tmp_path):
    for label in LABELS:
        value = str(tmp_path / f"{label}.named")
        monkeypatch.setenv(f"KEYSTEWARD_{label.upper()}", value)
        choice = getattr(family.resolve(), label)
        assert choice.value == value and choice.origin == "variable"
        assert choice.name == f"KEYSTEWARD_{label.upper()}"


# --------------------- client, config and check agree ----------------------


@pytest.mark.parametrize("config_side", ["new", "none"])
def test_client_config_and_check_agree(xdg, monkeypatch, capsys, config_side):
    config_home, _ = xdg
    path = None
    if config_side == "new":
        path = plant(config_home)
        monkeypatch.setenv("KEYSTEWARD_CONFIG", str(path))
    client_path = client.socket_path()
    if path is not None:
        loaded = cfg.load_config(str(path))
        assert client_path == cfg.socket_path(loaded)
        assert mach.service_name(client_path) == mach.service_name(
            cfg.socket_path(loaded)
        )
    _, out, _ = run_check(capsys)
    assert client_path == check_socket_line(out)


@pytest.mark.parametrize("which", ["KEYSTEWARD_SOCKET", "neither"])
def test_the_socket_variable_keeps_everyone_equal(
    xdg, monkeypatch, capsys, tmp_path, which
):
    plant(xdg[0])
    value = str(tmp_path / "chosen.sock")
    if which == "KEYSTEWARD_SOCKET":
        monkeypatch.setenv("KEYSTEWARD_SOCKET", value)
    loaded = cfg.load_config(str(xdg[0] / NEW["folder"] / "config.toml"))
    assert client.socket_path() == cfg.socket_path(loaded)
    _, out, _ = run_check(capsys)
    assert client.socket_path() == check_socket_line(out)


@pytest.mark.parametrize("which", ["KEYSTEWARD_SOCKET", "neither"])
def test_a_config_socket_field_keeps_everyone_equal(
    xdg, monkeypatch, capsys, tmp_path, which
):
    config_home, _ = xdg
    value = str(tmp_path / "from-file.sock")
    (config_home / NEW["folder"]).mkdir(parents=True)
    write_config(config_home / NEW["folder"], socket=value)
    new_path = config_home / NEW["folder"] / "config.toml"
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(new_path))
    if which == "KEYSTEWARD_SOCKET":
        monkeypatch.setenv("KEYSTEWARD_SOCKET", value)
    assert client.socket_path() == value
    _, out, _ = run_check(capsys)
    assert check_socket_line(out) == value


def test_the_client_tries_one_path_only(xdg, monkeypatch, tmp_path):
    config_home, state_home = xdg
    plant(config_home)
    new_socket = state_home / NEW["folder"] / "run" / NEW["socket"]
    new_socket.parent.mkdir(parents=True)
    new_socket.write_text("")
    tried = []

    def record(self, address):
        tried.append(address if isinstance(address, str) else address[0])
        raise ConnectionRefusedError(111, "refused")

    monkeypatch.setattr(cfg, "PLATFORM", "linux")
    monkeypatch.setattr(socket.socket, "connect", record)
    with pytest.raises(NotRunning):
        client.fetch("ALPHA_API_KEY")
    assert tried == [str(new_socket)]


# ------------------------------- named paths -------------------------------


def refuse_launch():
    """A stand-in launch that must never be reached."""
    raise AssertionError("start must not launch")


def test_an_untrusted_named_socket_folder_is_refused(
    xdg, monkeypatch, capsys, tmp_path
):
    config_home, _ = xdg
    plant(config_home)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o770)
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(shared / "s.sock"))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    assert not (shared / "s.sock").exists()
    err = capsys.readouterr().err
    assert "KEYSTEWARD_SOCKET" in err
    assert cli.check() == 1
    assert "KEYSTEWARD_SOCKET" in capsys.readouterr().err


def test_a_named_socket_that_is_a_link_is_refused(xdg, monkeypatch, capsys, tmp_path):
    config_home, state_home = xdg
    plant(config_home)
    state_home.mkdir(parents=True, exist_ok=True)
    (tmp_path / "victim").write_text("")
    link = state_home / "link.sock"
    link.symlink_to(tmp_path / "victim")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", str(link))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    monkeypatch.setattr(cli, "_launch", lambda paths: refuse_launch())
    assert cli.start() == 1
    assert cli.check() == 1


def test_a_trusted_named_socket_is_written_as_named(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home)
    named = str(state_home / "plain.sock")
    monkeypatch.setenv("KEYSTEWARD_SOCKET", named)
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    assert handed["socket"] == named


# ------------------------------- start and stop ----------------------------


def test_start_hands_the_launch_the_one_set_of_paths(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    config = plant(config_home)
    monkeypatch.setenv("KEYSTEWARD_CONFIG", str(config))
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    handed = {}

    def launch(paths):
        handed.update(paths)
        raise Stopped

    monkeypatch.setattr(cli, "_launch", launch)
    with pytest.raises(Stopped):
        cli.start()
    new_state = str(state_home / NEW["folder"])
    assert handed["state"] == new_state
    assert handed["socket"] == os.path.join(new_state, "run", NEW["socket"])
    assert handed["pid"] == os.path.join(new_state, "pid")


def test_stop_with_a_stale_pid_file_removes_only_that_file(xdg, monkeypatch, capsys):
    config_home, state_home = xdg
    plant(config_home)
    state = state_home / NEW["folder"]
    state.mkdir(parents=True)
    pid_file = state / "pid"
    pid_file.write_text("999999999\nstarted\ncommand\n")
    keep = state / "status"
    keep.write_text("keep")
    monkeypatch.setattr(cli, "_running_broker_pid", lambda: None)
    cli.stop()
    assert not pid_file.exists()
    assert keep.read_text() == "keep"


# --------------------------------- Windows ---------------------------------


def test_windows_keeps_its_fixed_names(xdg, monkeypatch):
    monkeypatch.setenv("ProgramData", "C:\\ProgramData")
    res = family.resolve(platform="win32")
    assert res.config.value == "C:\\ProgramData\\keysteward\\config.toml"
    assert res.state == "C:\\ProgramData\\keysteward\\state"
    assert res.socket.value == "\\\\.\\pipe\\keysteward"
    assert res.socket.origin == "default"


def test_windows_reads_only_the_keysteward_variable(xdg, monkeypatch):
    monkeypatch.setenv(OLD_PATH_VARIABLES[0], "\\\\.\\pipe\\from-old")
    choice = family.resolve(platform="win32").socket
    assert choice.value == "\\\\.\\pipe\\keysteward" and choice.origin == "default"
    monkeypatch.setenv("KEYSTEWARD_SOCKET", "\\\\.\\pipe\\from-new")
    choice = family.resolve(platform="win32").socket
    assert choice.value == "\\\\.\\pipe\\from-new" and choice.origin == "variable"


# ----------------------------- the ready handshake -------------------------


def test_the_daemon_environment_sets_the_ready_name():
    env = cli.daemon_environment({"PATH": "/x"}, "9")
    assert env["KEYSTEWARD_READY_FD"] == "9"


def test_the_daemon_reads_and_pops_the_ready_name(xdg, monkeypatch):
    read_fd, write_fd = os.pipe()
    monkeypatch.setenv("KEYSTEWARD_READY_FD", str(write_fd))
    daemon._send_ready_on_fd()
    assert "KEYSTEWARD_READY_FD" not in os.environ
    os.set_blocking(read_fd, False)
    try:
        assert os.read(read_fd, 1) == b"."
    except BlockingIOError:
        pytest.fail("the daemon never signalled the ready name")
    finally:
        os.close(read_fd)
        # The daemon closes the write end itself.
        with contextlib.suppress(OSError):
            os.close(write_fd)


@pytest.fixture(autouse=True)
def common_umask():
    """The trust walk refuses group-writable folders, so a run under a 002 umask
    must not make the folders these tests plant."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def test_a_mapping_passed_to_the_resolver_supplies_its_own_home(tmp_path):
    home = tmp_path / "home"
    got = family.resolve({"HOME": str(home)}, "linux")
    assert got.config.value == str(home / ".config" / "keysteward" / "config.toml")
    assert got.state == str(home / ".local" / "state" / "keysteward")
    mac = family.resolve({"HOME": str(home)}, "darwin")
    assert mac.log.value == str(home / "Library" / "Logs" / "keysteward.log")
